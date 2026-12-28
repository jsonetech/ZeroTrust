package d2note

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyInclusionRFC9162(t *testing.T) {
	// 3-leaf tree: L0, L1, L2; N01 = H(0x01 || L0 || L1); root = H(0x01 || N01 || L2)
	d0, d1, d2 := []byte("leaf-0"), []byte("leaf-1"), []byte("leaf-2")
	l0 := MerkleLeafHash(d0)
	l1 := MerkleLeafHash(d1)
	l2 := MerkleLeafHash(d2)
	n01 := MerkleNodeHash(l0, l1)
	root := MerkleNodeHash(n01, l2)

	if !VerifyInclusionRFC9162(d0, 0, 3, [][32]byte{l1, l2}, root) {
		t.Fatal("leaf 0 proof should verify")
	}
	if !VerifyInclusionRFC9162(d1, 1, 3, [][32]byte{l0, l2}, root) {
		t.Fatal("leaf 1 proof should verify")
	}
	if !VerifyInclusionRFC9162(d2, 2, 3, [][32]byte{n01}, root) {
		t.Fatal("leaf 2 proof should verify")
	}
	if !VerifyInclusionRFC9162(d0, 0, 1, nil, l0) {
		t.Fatal("single-leaf tree should verify with empty proof")
	}
	if VerifyInclusionRFC9162([]byte("tampered"), 0, 3, [][32]byte{l1, l2}, root) {
		t.Fatal("tampered leaf must fail")
	}
	if VerifyInclusionRFC9162(d0, 0, 3, [][32]byte{l1}, root) {
		t.Fatal("truncated proof must fail")
	}
	if VerifyInclusionRFC9162(d0, 0, 3, [][32]byte{l1, l2, l0}, root) {
		t.Fatal("extra proof sibling must fail")
	}
}

func TestVerifyBundleArtifactsReceiptAndMerkle(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recCanon := []byte(`{"id":"r1","kind":"attest"}`)
	payloadHash := sha256.Sum256(recCanon)
	pubHash := sha256.Sum256(pub)
	msg := append([]byte(ReceiptV12Domain), recCanon...)
	sig := ed25519.Sign(priv, msg)

	env := ReceiptEnvelope{
		Alg:           "Ed25519",
		Kid:           hex.EncodeToString(pubHash[:8]),
		PayloadSHA256: hex.EncodeToString(payloadHash[:]),
		PublicKeyHex:  hex.EncodeToString(pub),
		SignatureHex:  hex.EncodeToString(sig),
	}
	envBytes, _ := json.Marshal(env)
	leafBytes := RebuildSignedReceiptLeaf(env, recCanon)

	otherLeaf := MerkleLeafHash([]byte(`{"other":1}`))
	root := MerkleNodeHash(MerkleLeafHash(leafBytes), otherLeaf)

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "receipt.canonical.json"), recCanon, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "receipt.envelope.json"), envBytes, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "receipt.leaf.canonical.json"), leafBytes, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "inclusion-proof.txt"), []byte(hex.EncodeToString(otherLeaf[:])+"\n"), 0o600)

	trusted := [][]byte{pub}
	res, code, err := VerifyBundleArtifacts(dir, 0, 2, root[:], trusted)
	if err != nil || code != 0 {
		t.Fatalf("expected OK, got code=%d err=%v", code, err)
	}
	if !res.MerkleVerified || !res.ReceiptVerified || res.TSAStatus != "absent" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// A3-2: receipt with unknown publicKeyHex (attacker-controlled key) must fail policy (18).
	_, code, err = VerifyBundleArtifacts(dir, 0, 2, root[:], [][]byte{make([]byte, 32)})
	if err == nil || code != 18 {
		t.Fatalf("expected untrusted receipt key failure (18), got code=%d err=%v", code, err)
	}
	_, code, err = VerifyBundleArtifacts(dir, 0, 2, root[:], nil)
	if err == nil || code != 18 {
		t.Fatalf("expected missing trust keys failure (18), got code=%d err=%v", code, err)
	}

	// Tampered receipt leaf must fail with exit code 10 (crypto).
	_ = os.WriteFile(filepath.Join(dir, "receipt.leaf.canonical.json"), []byte(`{"tampered":true}`), 0o600)
	_, code, err = VerifyBundleArtifacts(dir, 0, 2, root[:], trusted)
	if err == nil || code != 10 {
		t.Fatalf("expected crypto failure (10), got code=%d err=%v", code, err)
	}
}
