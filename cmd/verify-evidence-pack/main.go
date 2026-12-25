package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: verify-evidence-pack <manifest.json> [--json]")
		os.Exit(2)
	}
	jsonOut := false
	path := ""
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
		} else if path == "" {
			path = a
		} else {
			fmt.Fprintln(os.Stderr, "unexpected argument:", a)
			os.Exit(2)
		}
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "missing manifest file path")
		os.Exit(2)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: read manifest:", err)
		os.Exit(3)
	}
	manifest, err := d2note.ParseEvidencePack(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(4)
	}
	verdict := d2note.VerifyEvidencePack(manifest)
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(verdict)
	} else if verdict.OK {
		fmt.Printf("OK: %s@%s (%d articles, %d envelopes, %d reports, %d drift warnings)\n",
			verdict.SystemID, verdict.SystemVersion, verdict.ComplianceCount,
			verdict.EnvelopeCount, verdict.TestReportCount, verdict.OutOfEnvelopeCount)
	} else {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", verdict.Errors)
	}
	if !verdict.OK {
		os.Exit(4)
	}
}
