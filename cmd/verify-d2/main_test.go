package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

type manifestFile struct {
	Cases []struct {
		ID           string          `json:"id"`
		NoteText     string          `json:"note_text"`
		Policy       json.RawMessage `json:"policy"`
		KeysProvided    bool            `json:"keys_provided"`
		AllowUnverified bool            `json:"allow_unverified"`
		ExpectOK        bool            `json:"expect_ok"`
		ExpectStatus string          `json:"expect_status"`
		ExpectExit   int             `json:"expect_exit"`
	} `json:"cases"`
}

func TestCLI_BundleWithWitnessKeysAndCRLF(t *testing.T) {
	dir := t.TempDir()
	wkDir := t.TempDir()

	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i + 1)
	}
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	msg := []byte(origin + "\n4\n" + rootB64 + "\n")

	pub1, priv1, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const ts uint64 = 1735140000
	tsBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBytes, ts)
	cosigMsg := d2note.ConstruirMensajeCosignatura(ts, msg)
	kid1 := d2note.DerivarKeyID("w1", 0x04, pub1)
	kid2 := d2note.DerivarKeyID("w2", 0x04, pub2)
	p1 := append(append(append([]byte(nil), kid1...), tsBytes...), ed25519.Sign(priv1, cosigMsg)...)
	p2 := append(append(append([]byte(nil), kid2...), tsBytes...), ed25519.Sign(priv2, cosigMsg)...)
	sig1 := base64.StdEncoding.EncodeToString(p1)
	sig2 := base64.StdEncoding.EncodeToString(p2)

	if err := os.WriteFile(filepath.Join(wkDir, "w1.hex"), []byte(hex.EncodeToString(pub1)+"\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wkDir, "w2.hex"), []byte(hex.EncodeToString(pub2)+"\r\n"), 0644); err != nil {
		t.Fatal(err)
	}

	noteCRLF := origin + "\r\n4\r\n" + rootB64 + "\r\n\r\n— w1 " + sig1 + "\r\n— w2 " + sig2 + "\r\n"
	if err := os.WriteFile(filepath.Join(dir, "checkpoint.note"), []byte(noteCRLF), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "root.bin"), root, 0644); err != nil {
		t.Fatal(err)
	}
	cp := `{"root":"` + hex.EncodeToString(root) + `","tree_size":4,"leaf_index":2}`
	if err := os.WriteFile(filepath.Join(dir, "checkpoint.json"), []byte(cp), 0644); err != nil {
		t.Fatal(err)
	}

	out := run(cliOptions{bundleDir: dir, witnessKeysDir: wkDir})
	if !out.OK || out.ExitCode != ExitOK || out.Status != "OK" {
		t.Fatalf("expected OK exit 0, got %+v", out)
	}
	if out.Verified != 2 {
		t.Fatalf("expected 2 verified cosignatures, got %d", out.Verified)
	}
}

func TestCLI_SharedVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m manifestFile
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if len(m.Cases) == 0 {
		t.Fatal("manifest has no test cases")
	}

	for _, tc := range m.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			tmp := t.TempDir()
			notePath := filepath.Join(tmp, "checkpoint.note")
			if err := os.WriteFile(notePath, []byte(tc.NoteText), 0644); err != nil {
				t.Fatal(err)
			}
			opts := cliOptions{noteFile: notePath, allowUnverified: tc.AllowUnverified}
			if len(tc.Policy) > 0 && string(tc.Policy) != "null" {
				policyPath := filepath.Join(tmp, "policy.json")
				if err := os.WriteFile(policyPath, tc.Policy, 0644); err != nil {
					t.Fatal(err)
				}
				opts.policyFile = policyPath
			}
			out := run(opts)
			if out.OK != tc.ExpectOK || out.Status != tc.ExpectStatus || out.ExitCode != tc.ExpectExit {
				t.Fatalf("case %s mismatch: got ok=%v status=%s exit=%d msg=%q; want ok=%v status=%s exit=%d",
					tc.ID, out.OK, out.Status, out.ExitCode, out.Message,
					tc.ExpectOK, tc.ExpectStatus, tc.ExpectExit)
			}
		})
	}
}
