package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------
// Test fixtures: build minimal bundle directories
// ---------------------------------------------------------------

func makeValidBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	rootHex := "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

	cp := map[string]interface{}{
		"root":       rootHex,
		"tree_size":  uint64(12),
		"leaf_index": uint64(5),
	}
	cpBytes, _ := json.Marshal(cp)
	os.WriteFile(filepath.Join(dir, "checkpoint.json"), cpBytes, 0644)

	rootBin := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rootBin[i] = byte('0' + i)
	}
	os.WriteFile(filepath.Join(dir, "root.bin"), rootBin, 0644)

	note := "nexus-zt.log/303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f\n12\nMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk8=\n\n— w-ed1 RFo/ZwAAAABnbCKgUEMdM6dWfWL5IJ9uV96P5DvJIcD1WRJjn9Dy8PEXlP4dvplweh0Da+kKDmjwuA/pk6vGHRcsDOwbBhq+EmqeBg==\n— w-ed2 6dexuwAAAABnbCKgs6LAHpNogXmjwBI4z/QIZVlw5sky7eH4M7/vI939qw/jsW1rEldoA9ThVrSb1RW6jQXZRTewxS/rE55qS63jCQ==\n"
	os.WriteFile(filepath.Join(dir, "checkpoint.note"), []byte(note), 0644)

	return dir
}

func makeNoSigBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	rootHex := "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

	cp := map[string]interface{}{
		"root":       rootHex,
		"tree_size":  uint64(12),
		"leaf_index": uint64(5),
	}
	cpBytes, _ := json.Marshal(cp)
	os.WriteFile(filepath.Join(dir, "checkpoint.json"), cpBytes, 0644)

	rootBin := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rootBin[i] = byte('0' + i)
	}
	os.WriteFile(filepath.Join(dir, "root.bin"), rootBin, 0644)

	note := "nexus-zt.log/303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f\n12\nMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk8=\n"
	os.WriteFile(filepath.Join(dir, "checkpoint.note"), []byte(note), 0644)

	return dir
}

func makeZeroCosigBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	rootHex := "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

	cp := map[string]interface{}{
		"root":       rootHex,
		"tree_size":  uint64(12),
		"leaf_index": uint64(5),
	}
	cpBytes, _ := json.Marshal(cp)
	os.WriteFile(filepath.Join(dir, "checkpoint.json"), cpBytes, 0644)

	rootBin := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rootBin[i] = byte('0' + i)
	}
	os.WriteFile(filepath.Join(dir, "root.bin"), rootBin, 0644)

	// All-zero 76-byte payload in base64 (from manifest.json A3_zero_cosigs cases)
	zeroPayload := make([]byte, 76) // all zeros
	zeroB64 := base64.StdEncoding.EncodeToString(zeroPayload)
	note := "nexus-zt.log/303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f\n12\nMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk8=\n\n— w-ed1 " + zeroB64 + "\n— w-ed2 " + zeroB64 + "\n"
	os.WriteFile(filepath.Join(dir, "checkpoint.note"), []byte(note), 0644)

	return dir
}

func makeLegacyBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	rootHex := "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
	cp := map[string]interface{}{
		"root":       rootHex,
		"tree_size":  uint64(1),
		"leaf_index": uint64(0),
	}
	cpBytes, _ := json.Marshal(cp)
	os.WriteFile(filepath.Join(dir, "checkpoint.json"), cpBytes, 0644)

	rootBin := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rootBin[i] = byte('0' + i)
	}
	os.WriteFile(filepath.Join(dir, "root.bin"), rootBin, 0644)

	note := "nexus-zt.tlog/v1/abc\n1\nMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk8=\n-- w1 sig\n"
	os.WriteFile(filepath.Join(dir, "checkpoint.note"), []byte(note), 0644)

	return dir
}

func makeTamperedManifest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	manifest := map[string]interface{}{
		"schemaVersion": "1.0",
		"system": map[string]interface{}{
			"systemId":      "test-system",
			"version":       "1.0",
			"name":          "Test System",
			"role":          "provider",
			"riskTier":      "minimal",
			"blockedDeploy": false,
		},
		"retention": map[string]interface{}{
			"systemId":           "test-system",
			"retentionClass":     "six_months",
			"minRetainUntilUnix": uint64(9999999999),
			"updatedAtUnix":      uint64(1000),
		},
		"envelopes":              []interface{}{},
		"testReports":            []interface{}{},
		"complianceArticles":     []string{"Art. 6(1)"},
		"retentionSealReceiptId": "",
		"exportedAtUnix":         uint64(1000),
	}
	manifestBytes, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(dir, "manifest.json"), manifestBytes, 0644)

	return dir
}

// ---------------------------------------------------------------
// verify_d2 tests
// ---------------------------------------------------------------

func TestVerifyD2_OK(t *testing.T) {
	dir := makeValidBundle(t)

	// Start server with trusted keys matching w-ed1 and w-ed2
	ed1Hex := "759eb2d3e62d23e19274ec7349a5779976b8594406c420e75f0f1b237b7ea6f0"
	ed2Hex := "19bdf0a9dc8a827371b5f18bfc896ff4f30c2fda171a3e5144438cb0430388b9"

	// Save keys as .hex files in a witness-keys dir
	wkDir := t.TempDir()
	os.WriteFile(filepath.Join(wkDir, "w-ed1.hex"), []byte(ed1Hex), 0644)
	os.WriteFile(filepath.Join(wkDir, "w-ed2.hex"), []byte(ed2Hex), 0644)

	result := callVerifyD2(t, dir, wkDir, "", false)
	if result["ok"] != true {
		t.Fatalf("expected ok=true, got %v", result["ok"])
	}
	if result["status"] != "OK" {
		t.Fatalf("expected status=OK, got %v", result["status"])
	}
	if result["exit_code"] != 0 {
		t.Fatalf("expected exit_code=0, got %v", result["exit_code"])
	}
}

func TestVerifyD2_NoTrustKeys(t *testing.T) {
	dir := makeValidBundle(t)

	result := callVerifyD2(t, dir, "", "", false)
	if result["ok"] != false {
		t.Fatalf("expected ok=false, got %v", result["ok"])
	}
	if result["status"] != "FAIL" && result["status"] != "UNVERIFIED" {
		t.Fatalf("expected status=FAIL or UNVERIFIED, got %v", result["status"])
	}
	// Exit code must not be 0
	exitCode := exitCodeFrom(result)
	if exitCode == 0 {
		t.Fatalf("expected exit_code != 0 (fail-closed), got 0")
	}
}

func TestVerifyD2_ZeroCosignatures(t *testing.T) {
	dir := makeZeroCosigBundle(t)

	ed1Hex := "759eb2d3e62d23e19274ec7349a5779976b8594406c420e75f0f1b237b7ea6f0"
	ed2Hex := "19bdf0a9dc8a827371b5f18bfc896ff4f30c2fda171a3e5144438cb0430388b9"

	wkDir := t.TempDir()
	os.WriteFile(filepath.Join(wkDir, "w-ed1.hex"), []byte(ed1Hex), 0644)
	os.WriteFile(filepath.Join(wkDir, "w-ed2.hex"), []byte(ed2Hex), 0644)

	setupTrustedKeys(t, []string{})
	defer resetTrustedKeys(t)

	result := callVerifyD2(t, dir, wkDir, "", false)
	if result["ok"] != false {
		t.Fatalf("expected ok=false for zero cosignatures, got %v", result["ok"])
	}
	exitCode := exitCodeFrom(result)
	t.Logf("zero cosig result: exit_code=%d, status=%v, details=%v", exitCode, result["status"], result["details"])
	if exitCode != 17 && exitCode != 10 {
		t.Fatalf("expected exit_code 17 or 10, got %v", exitCode)
	}
}

func TestVerifyD2_LegacyOrigin(t *testing.T) {
	dir := makeLegacyBundle(t)

	result := callVerifyD2(t, dir, "", "", false)
	if result["ok"] != false {
		t.Fatalf("expected ok=false for legacy, got %v", result["ok"])
	}
	exitCode := exitCodeFrom(result)
	if exitCode != 17 {
		t.Fatalf("expected exit_code=17 for legacy, got %v", exitCode)
	}
	if result["legacy"] != true {
		t.Fatalf("expected legacy=true, got %v", result["legacy"])
	}
}

func TestVerifyD2_AllowUnverified(t *testing.T) {
	dir := makeValidBundle(t)

	result := callVerifyD2(t, dir, "", "", true)
	// Without trust keys, allow_unverified → UNVERIFIED with exit != 0
	if result["status"] != "UNVERIFIED" {
		t.Fatalf("expected status=UNVERIFIED with --allow-unverified and no keys, got %v", result["status"])
	}
	exitCode := exitCodeFrom(result)
	if exitCode == 0 {
		t.Fatalf("expected exit_code != 0 for UNVERIFIED, got 0")
	}
}

// ---------------------------------------------------------------
// verify_evidence_pack tests
// ---------------------------------------------------------------

func TestVerifyEvidencePack_FabricatedManifest(t *testing.T) {
	dir := t.TempDir()

	// Fabricated manifest with made-up seal and no valid signatures
	manifest := map[string]interface{}{
		"schemaVersion": "1.0",
		"system": map[string]interface{}{
			"systemId":      "fake-system",
			"version":       "1.0",
			"name":          "Fake",
			"role":          "provider",
			"riskTier":      "minimal",
			"blockedDeploy": false,
		},
		"retention": map[string]interface{}{
			"systemId":           "fake-system",
			"retentionClass":     "six_months",
			"minRetainUntilUnix": uint64(9999999999),
			"updatedAtUnix":      uint64(1000),
		},
		"envelopes":              []interface{}{},
		"testReports":            []interface{}{},
		"complianceArticles":     []string{"Art. 6(1)"},
		"retentionSealReceiptId": "",
		"exportedAtUnix":         uint64(1000),
	}
	manifestBytes, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(dir, "manifest.json"), manifestBytes, 0644)

	// Server with trusted keys but no valid seal → should fail
	ed1Hex := "759eb2d3e62d23e19274ec7349a5779976b8594406c420e75f0f1b237b7ea6f0"
	trustedKey := ed1Hex

	// Save trusted key as a policy file for the server
	// Actually, we test via the tool directly which uses the server's trusted keys
	// We need to set up trustedKeys global for this test
	// But since we're calling the tool function directly, we need to set up the globals

	// For this test, just verify the manifest is rejected due to missing seal
	// We need trusted keys configured for the test
	setupTrustedKeys(t, []string{trustedKey})
	defer resetTrustedKeys(t)

	result := callVerifyEvidencePack(t, dir, "", "", false)
	if result["ok"] != false {
		t.Fatalf("expected ok=false for fabricated manifest, got %v", result["ok"])
	}
	exitCode := exitCodeFrom(result)
	if exitCode != 10 && exitCode != 18 {
		t.Fatalf("expected exit_code 10 or 18, got %v", exitCode)
	}
}

func TestVerifyEvidencePack_TamperedManifest(t *testing.T) {
	dir := makeTamperedManifest(t)

	// Tamper: change one byte in the manifest file
	manifestPath := filepath.Join(dir, "manifest.json")
	data, _ := os.ReadFile(manifestPath)
	if len(data) > 10 {
		data[10] ^= 0xFF
		os.WriteFile(manifestPath, data, 0644)
	}

	setupTrustedKeys(t, []string{"759eb2d3e62d23e19274ec7349a5779976b8594406c420e75f0f1b237b7ea6f0"})
	defer resetTrustedKeys(t)

	result := callVerifyEvidencePack(t, dir, "", "", false)
	if result["ok"] != false {
		t.Fatalf("expected ok=false for tampered manifest, got %v", result["ok"])
	}
	exitCode := exitCodeFrom(result)
	if exitCode != 10 {
		t.Fatalf("expected exit_code=10 for tampered manifest, got %v", exitCode)
	}
}

// ---------------------------------------------------------------
// explain_verdict tests
// ---------------------------------------------------------------

func TestExplainVerdict_ExitCodes(t *testing.T) {
	tests := []struct {
		code     int
		contains string
	}{
		{0, "OK"},
		{17, "QUORUM"},
		{18, "POLICY"},
		{10, "CRYPTO"},
		{4, "FORMAT"},
		{3, "READ"},
		{2, "USAGE"},
	}
	for _, tt := range tests {
		result := callExplainVerdict(t, tt.code, "", true)
		explanation := result["explanation"].(string)
		if !strings.Contains(explanation, tt.contains) {
			t.Errorf("exit_code %d: expected explanation to contain %q, got %q", tt.code, tt.contains, explanation)
		}
	}
}

func TestExplainVerdict_Status(t *testing.T) {
	result := callExplainVerdict(t, 0, "UNVERIFIED", false)
	explanation := result["explanation"].(string)
	if !strings.Contains(explanation, "UNVERIFIED") {
		t.Errorf("expected explanation to contain UNVERIFIED, got %q", explanation)
	}
}

// ---------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------

func exitCodeFrom(result map[string]interface{}) int {
	v := result["exit_code"]
	switch nv := v.(type) {
	case float64:
		return int(nv)
	case int:
		return nv
	case int64:
		return int(nv)
	default:
		return -1
	}
}

func callVerifyD2(t *testing.T, bundleDir, witnessKeysDir, policyFile string, allowUnverified bool) map[string]interface{} {
	t.Helper()
	params := map[string]interface{}{
		"name": "verify_d2",
		"arguments": map[string]interface{}{
			"bundle_dir":       bundleDir,
			"allow_unverified": allowUnverified,
			"json":             true,
		},
	}
	if witnessKeysDir != "" {
		params["arguments"].(map[string]interface{})["witness_keys_dir"] = witnessKeysDir
	}
	if policyFile != "" {
		params["arguments"].(map[string]interface{})["policy_file"] = policyFile
	}

	argsBytes, _ := json.Marshal(params)
	return handleToolCallHelper("verify_d2", argsBytes)
}

func callVerifyEvidencePack(t *testing.T, packDir, policyFile, trustKeysDir string, allowUnverified bool) map[string]interface{} {
	t.Helper()
	params := map[string]interface{}{
		"name": "verify_evidence_pack",
		"arguments": map[string]interface{}{
			"pack_dir":         packDir,
			"allow_unverified": allowUnverified,
			"json":             true,
		},
	}
	if policyFile != "" {
		params["arguments"].(map[string]interface{})["policy_file"] = policyFile
	}
	if trustKeysDir != "" {
		params["arguments"].(map[string]interface{})["trust_keys_dir"] = trustKeysDir
	}

	argsBytes, _ := json.Marshal(params)
	return handleToolCallHelper("verify_evidence_pack", argsBytes)
}

func callExplainVerdict(t *testing.T, exitCode int, status string, hasExitCode bool) map[string]interface{} {
	t.Helper()
	args := map[string]interface{}{"name": "explain_verdict"}
	argMap := map[string]interface{}{}
	if hasExitCode {
		argMap["exit_code"] = exitCode
	}
	if status != "" {
		argMap["status"] = status
	}
	args["arguments"] = argMap

	argsBytes, _ := json.Marshal(args)
	return handleToolCallHelper("explain_verdict", argsBytes)
}

func handleToolCallHelper(toolName string, argsBytes []byte) map[string]interface{} {
	var call toolCall
	if err := json.Unmarshal(argsBytes, &call); err != nil {
		panic(err)
	}
	call.Name = toolName

	argsBytes2, _ := json.Marshal(call)
	var params json.RawMessage = argsBytes2

	resp := handleToolCall(nil, params)
	if resp.Error != nil {
		return map[string]interface{}{
			"ok":        false,
			"error":     resp.Error.Message,
			"exit_code": -1,
		}
	}
	resultMap, ok := resp.Result.(map[string]interface{})
	if !ok {
		return map[string]interface{}{
			"ok":        false,
			"error":     "unexpected result type",
			"exit_code": -1,
		}
	}
	return resultMap
}

// setupTrustedKeys configures the global trustedKeys for testing
func setupTrustedKeys(t *testing.T, hexKeys []string) {
	t.Helper()
	trustedKeys = nil
	for _, hk := range hexKeys {
		b, err := hex.DecodeString(hk)
		if err != nil {
			t.Fatalf("invalid test key %q: %v", hk, err)
		}
		trustedKeys = append(trustedKeys, b)
	}
	trustedPolicy = nil
}

// resetTrustedKeys clears the global trustedKeys after test
func resetTrustedKeys(t *testing.T) {
	t.Helper()
	trustedKeys = nil
	trustedPolicy = nil
}
