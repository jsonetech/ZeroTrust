package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

const (
	exitOK     = 0
	exitUsage  = 2
	exitRead   = 3
	exitFormat = 4
)

type cliOptions struct {
	path            string
	policyFile      string
	trustKeysDir    string
	allowUnverified bool
	jsonOutput      bool
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--policy":
			if i+1 >= len(args) {
				return opts, errors.New("--policy requires a file path")
			}
			i++
			opts.policyFile = args[i]
		case "--trust-keys":
			if i+1 >= len(args) {
				return opts, errors.New("--trust-keys requires a directory path")
			}
			i++
			opts.trustKeysDir = args[i]
		case "--allow-unverified":
			opts.allowUnverified = true
		case "--json":
			opts.jsonOutput = true
		default:
			if len(args[i]) > 0 && args[i][0] == '-' {
				return opts, errors.New("unknown flag: " + args[i])
			}
			if opts.path != "" {
				return opts, errors.New("unexpected argument: " + args[i])
			}
			opts.path = args[i]
		}
	}
	if opts.path == "" {
		return opts, errors.New("usage: verify-evidence-pack <pack-dir|manifest.json> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]")
	}
	return opts, nil
}

func readPackDocument(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		for _, name := range []string{"manifest.json", "evidence-pack.json"} {
			data, err := os.ReadFile(filepath.Join(path, name))
			if err == nil {
				return data, nil
			}
		}
		return nil, errors.New("manifest.json not found in evidence pack directory")
	}
	return os.ReadFile(path)
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		os.Exit(exitUsage)
	}

	var policy *d2note.Policy
	if opts.policyFile != "" {
		policy, err = d2note.CargarPolicy(opts.policyFile)
		if err != nil {
			var fmtErr *d2note.PolicyFormatError
			if errors.As(err, &fmtErr) {
				fmt.Fprintln(os.Stderr, "FAIL: policy invalid: "+err.Error())
				os.Exit(exitFormat)
			}
			fmt.Fprintln(os.Stderr, "FAIL: policy not readable: "+err.Error())
			os.Exit(exitRead)
		}
	}
	if opts.trustKeysDir != "" {
		keys, err := d2note.LeerClavesWitness(opts.trustKeysDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "FAIL: trust-keys/ not readable: "+err.Error())
			os.Exit(exitRead)
		}
		policy = d2note.MergeWitnessKeysIntoPolicy(policy, keys)
	}

	raw, err := readPackDocument(opts.path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: read manifest: "+err.Error())
		os.Exit(exitRead)
	}

	manifest, seal, canon, err := d2note.ParseEvidencePackDocument(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		os.Exit(exitFormat)
	}
	// A separate retentionSeal.json in a pack directory takes precedence over a wrapper seal.
	if info, statErr := os.Stat(opts.path); statErr == nil && info.IsDir() {
		if sealRaw, readErr := os.ReadFile(filepath.Join(opts.path, "retentionSeal.json")); readErr == nil {
			var fileSeal d2note.EvidencePackSeal
			if jsonErr := json.Unmarshal(sealRaw, &fileSeal); jsonErr != nil {
				fmt.Fprintln(os.Stderr, "FAIL: invalid retentionSeal.json: "+jsonErr.Error())
				os.Exit(exitFormat)
			}
			seal = &fileSeal
		}
	}

	verdict := d2note.VerifyEvidencePackStrict(manifest, seal, canon, policy.TrustedReceiptKeys(), opts.allowUnverified)
	if opts.jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(verdict)
	} else if verdict.OK {
		fmt.Printf("OK: %s@%s (%d articles, %d envelopes, %d reports, %d drift warnings)\n",
			verdict.SystemID, verdict.SystemVersion, verdict.ComplianceCount,
			verdict.EnvelopeCount, verdict.TestReportCount, verdict.OutOfEnvelopeCount)
	} else if verdict.Status == "UNVERIFIED" {
		fmt.Fprintln(os.Stderr, verdict.Errors)
	} else {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", verdict.Errors)
	}
	os.Exit(verdict.ExitCode)
}
