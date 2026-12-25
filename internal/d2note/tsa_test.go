package d2note

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyRealOpenSSLTSAFixtures(t *testing.T) {
	base := filepath.Join("..", "..", "..", "NexusZT", "crates", "nexus-gateway", "tests", "fixtures")
	if _, err := os.Stat(filepath.Join(base, "tsa", "resp.tsr")); err != nil {
		t.Skip("NexusZT TSA fixtures not present")
	}

	data, err := os.ReadFile(filepath.Join(base, "tsa", "data.txt"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(base, "tsa", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	caRoots, err := parsePEMCerts(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	respDER, err := os.ReadFile(filepath.Join(base, "tsa", "resp.tsr"))
	if err != nil {
		t.Fatal(err)
	}
	if code, err := VerifyTSATokenDER(respDER, data, caRoots, nil); err != nil {
		t.Fatalf("resp.tsr should verify: code=%d err=%v", code, err)
	}

	// Wrong data must fail with crypto error (10).
	if code, err := VerifyTSATokenDER(respDER, []byte("wrong data"), caRoots, nil); err == nil || code != 10 {
		t.Fatalf("wrong data must fail with 10, got code=%d err=%v", code, err)
	}

	// Intermediate CA chain fixture.
	chainRootPEM, err := os.ReadFile(filepath.Join(base, "ocsp-chain", "root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	chainRoots, err := parsePEMCerts(chainRootPEM)
	if err != nil {
		t.Fatal(err)
	}
	respChainDER, err := os.ReadFile(filepath.Join(base, "tsa", "resp-chain.tsr"))
	if err != nil {
		t.Fatal(err)
	}
	if code, err := VerifyTSATokenDER(respChainDER, data, chainRoots, nil); err != nil {
		t.Fatalf("resp-chain.tsr should verify: code=%d err=%v", code, err)
	}
	// Wrong root CA must fail with crypto error (10).
	if code, err := VerifyTSATokenDER(respChainDER, data, caRoots, nil); err == nil || code != 10 {
		t.Fatalf("wrong root CA must fail with 10, got code=%d err=%v", code, err)
	}
}
