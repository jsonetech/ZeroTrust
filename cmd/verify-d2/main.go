package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

// Unified CLI exit codes shared across all ZeroTrust D2/C2SP verifier clients.
const (
	ExitOK      = 0
	ExitUsage   = 2
	ExitRead    = 3
	ExitFormat  = 4
	ExitCrypto  = 10
	ExitQuorum  = 17
	ExitPolicy  = 18
)

type CheckpointJSON struct {
	Root      string `json:"root"`
	TreeSize  uint64 `json:"tree_size"`
	LeafIndex uint64 `json:"leaf_index"`
}

type VerdictOutput struct {
	OK          bool     `json:"ok"`
	Status      string   `json:"status"` // "OK", "WARNING", "FAIL"
	ExitCode    int      `json:"exit_code"`
	Origin      string   `json:"origin,omitempty"`
	TreeSize    uint64   `json:"tree_size,omitempty"`
	Root        string   `json:"root,omitempty"`
	Cosigs      int      `json:"cosignatures"`
	Verified    int      `json:"verified"`
	Legacy          bool     `json:"legacy,omitempty"`
	LogVerified     bool     `json:"log_verified,omitempty"`
	MerkleVerified  bool     `json:"merkle_verified,omitempty"`
	ReceiptVerified bool     `json:"receipt_verified,omitempty"`
	TSAStatus       string   `json:"tsa_status,omitempty"`
	Message         string   `json:"message"`
}

type cliOptions struct {
	bundleDir      string
	noteFile       string
	witnessKeysDir string
	policyFile     string
	jsonOutput     bool
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		os.Exit(ExitUsage)
	}

	out := run(opts)
	if opts.jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else if out.OK {
		fmt.Println(out.Message)
	} else {
		fmt.Fprintln(os.Stderr, "FAIL: "+out.Message)
	}
	os.Exit(out.ExitCode)
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions
	if len(args) == 0 {
		return opts, errors.New("usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json] | verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--json]")
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "verify":
			// Optional subcommand alias for ergonomic CLI usage.
			continue
		case "--policy":
			if i+1 >= len(args) {
				return opts, errors.New("--policy requires a file path")
			}
			i++
			opts.policyFile = args[i]
		case "--note":
			if i+1 >= len(args) {
				return opts, errors.New("--note requires a file path")
			}
			i++
			opts.noteFile = args[i]
		case "--witness-keys":
			if i+1 >= len(args) {
				return opts, errors.New("--witness-keys requires a directory path")
			}
			i++
			opts.witnessKeysDir = args[i]
		case "--json":
			opts.jsonOutput = true
		default:
			if strings.HasPrefix(arg, "-") {
				return opts, errors.New("unknown flag: " + arg)
			}
			if opts.bundleDir == "" && opts.noteFile == "" {
				opts.bundleDir = arg
			} else if opts.witnessKeysDir == "" {
				opts.witnessKeysDir = arg
			} else {
				return opts, errors.New("unexpected positional argument: " + arg)
			}
		}
	}

	if opts.bundleDir == "" && opts.noteFile == "" {
		return opts, errors.New("must specify <bundle-dir> or --note <file>")
	}
	return opts, nil
}

func mergeWitnessKeysIntoPolicy(policy *d2note.Policy, witnessKeys map[string][]byte) *d2note.Policy {
	if len(witnessKeys) == 0 {
		return policy
	}
	merged := &d2note.Policy{}
	if policy != nil {
		merged.LogVkeys = append(merged.LogVkeys, policy.LogVkeys...)
		merged.Witnesses = append(merged.Witnesses, policy.Witnesses...)
	}
	existing := make(map[string]bool, len(merged.Witnesses))
	for _, w := range merged.Witnesses {
		existing[w.Name] = true
	}
	for wid, pk := range witnessKeys {
		if existing[wid] {
			continue
		}
		merged.Witnesses = append(merged.Witnesses, d2note.WitnessPolicy{
			Name:      wid,
			Operator:  wid,
			PublicKey: pk,
		})
	}
	return merged
}

func run(opts cliOptions) VerdictOutput {
	var policy *d2note.Policy
	if opts.policyFile != "" {
		var err error
		policy, err = d2note.CargarPolicy(opts.policyFile)
		if err != nil {
			var fmtErr *d2note.PolicyFormatError
			if errors.As(err, &fmtErr) {
				return failVerdict(ExitFormat, "policy invalid: "+err.Error())
			}
			return failVerdict(ExitRead, "policy not readable: "+err.Error())
		}
	}

	var (
		cpJSON  *CheckpointJSON
		rootBin []byte
		noteRaw []byte
		err     error
	)

	if opts.bundleDir != "" {
		cpJSON, err = leerCheckpointJSON(opts.bundleDir)
		if err != nil {
			code := ExitRead
			if !os.IsNotExist(err) && !errors.Is(err, os.ErrPermission) {
				code = ExitFormat
			}
			return failVerdict(code, err.Error())
		}

		rootBin, err = os.ReadFile(filepath.Join(opts.bundleDir, "root.bin"))
		if err != nil {
			return failVerdict(ExitRead, "root.bin not readable: "+err.Error())
		}
		if len(rootBin) != 32 {
			return failVerdict(ExitFormat, "root.bin must be exactly 32 bytes")
		}

		notePath := opts.noteFile
		if notePath == "" {
			notePath = filepath.Join(opts.bundleDir, "checkpoint.note")
		}
		noteRaw, err = os.ReadFile(notePath)
		if err != nil {
			return failVerdict(ExitRead, "checkpoint.note not readable: "+err.Error())
		}
	} else {
		noteRaw, err = os.ReadFile(opts.noteFile)
		if err != nil {
			return failVerdict(ExitRead, "checkpoint.note not readable: "+err.Error())
		}
	}

	normalized := d2note.NormalizarLineEndings(string(noteRaw))

	note, err := d2note.ParseNotaD2(normalized)
	if err != nil {
		return failVerdict(ExitFormat, err.Error())
	}
	if note.IsLegacy {
		return VerdictOutput{
			OK:       false,
			Status:   "FAIL",
			ExitCode: ExitQuorum,
			Origin:   note.Origin,
			Legacy:   true,
			Message:  "legacy origin " + note.Origin + " is not witnessed (D2 not applicable)",
		}
	}

	var bundleRes d2note.BundleVerification
	if cpJSON != nil {
		if err := d2note.VerificarRootContraJSON(note, rootBin, cpJSON.TreeSize); err != nil {
			return failVerdict(ExitCrypto, err.Error())
		}
		if err := d2note.LeafIndexValido(cpJSON.LeafIndex, cpJSON.TreeSize); err != nil {
			return failVerdict(ExitFormat, err.Error())
		}
		var bCode int
		bundleRes, bCode, err = d2note.VerifyBundleArtifacts(opts.bundleDir, cpJSON.LeafIndex, cpJSON.TreeSize, note.Root)
		if err != nil {
			return failVerdict(bCode, err.Error())
		}
	}

	var keysProvided bool
	if opts.witnessKeysDir != "" {
		witnessKeys, err := d2note.LeerClavesWitness(opts.witnessKeysDir)
		if err != nil {
			return failVerdict(ExitRead, "witness-keys/ not readable: "+err.Error())
		}
		policy = mergeWitnessKeysIntoPolicy(policy, witnessKeys)
		keysProvided = true
	}
	if policy != nil {
		keysProvided = true
	}

	lines := strings.Split(normalized, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var sigLines []string
	if len(lines) > 3 {
		sigLines = lines[3:]
	}

	if err := d2note.ProcesarFirmas(note, sigLines, policy); err != nil {
		code := classifyError(err.Error())
		return failVerdict(code, err.Error())
	}

	veredicto, _, err := d2note.VerificarQuorum(note, policy, note.LogSignatureVerified, keysProvided)
	if err != nil {
		code := classifyError(err.Error())
		return VerdictOutput{
			OK:          false,
			Status:      "FAIL",
			ExitCode:    code,
			Origin:      note.Origin,
			TreeSize:    note.TreeSize,
			Root:        hex.EncodeToString(note.Root),
			Cosigs:      note.CosignaturasDistintas(),
			Verified:    note.CosignaturasVerificadas(),
			LogVerified: note.LogSignatureVerified,
			Message:     err.Error(),
		}
	}

	status := "OK"
	if strings.HasPrefix(veredicto, "WARNING:") {
		status = "WARNING"
	}
	return VerdictOutput{
		OK:          true,
		Status:      status,
		ExitCode:    ExitOK,
		Origin:      note.Origin,
		TreeSize:    note.TreeSize,
		Root:        hex.EncodeToString(note.Root),
		Cosigs:          note.CosignaturasDistintas(),
		Verified:        note.CosignaturasVerificadas(),
		LogVerified:     note.LogSignatureVerified,
		MerkleVerified:  bundleRes.MerkleVerified,
		ReceiptVerified: bundleRes.ReceiptVerified,
		TSAStatus:       bundleRes.TSAStatus,
		Message:         veredicto,
	}
}

func failVerdict(code int, msg string) VerdictOutput {
	return VerdictOutput{
		OK:       false,
		Status:   "FAIL",
		ExitCode: code,
		Message:  msg,
	}
}

func classifyError(msg string) int {
	switch {
	case strings.Contains(msg, "log checkpoint signature required") ||
		strings.Contains(msg, "log signature required but no log key"):
		return ExitPolicy
	case strings.Contains(msg, "log signature invalid") ||
		strings.Contains(msg, "key_id mismatch") ||
		strings.Contains(msg, "root differs"):
		return ExitCrypto
	case strings.Contains(msg, "at least 2 witness cosignatures") ||
		strings.Contains(msg, "needs at least 2 witness cosignatures"):
		return ExitQuorum
	case strings.Contains(msg, "invalid D2 signature line") ||
		strings.Contains(msg, "blank line") ||
		strings.Contains(msg, "not base64") ||
		strings.Contains(msg, "does not match origin"):
		return ExitFormat
	default:
		return ExitQuorum
	}
}

func leerCheckpointJSON(dir string) (*CheckpointJSON, error) {
	data, err := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	if err != nil {
		return nil, err
	}
	var cp CheckpointJSON
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, err
	}
	if len(cp.Root) != 64 {
		return nil, errors.New("checkpoint.json root must be 64 hex characters")
	}
	for _, c := range cp.Root {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("checkpoint.json root must be lowercase hex")
		}
	}
	return &cp, nil
}
