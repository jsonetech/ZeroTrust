package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

// ---------------------------------------------------------------
// MCP stdio server for ZeroTrust D2/C2SP offline verification.
// Only stdlib + internal/d2note. No external MCP SDK.
// ---------------------------------------------------------------

var (
	trustedKeys   [][]byte // Ed25519 public keys configured at startup
	trustedPolicy *d2note.Policy
)

func main() {
	trustedKeyHex := flag.String("trusted-key", "", "Ed25519 trusted key in hex (repeatable; pass --trusted-key multiple times)")
	trustedPolicyPath := flag.String("trusted-policy", "", "Path to trusted policy JSON file")
	parseOnly := flag.Bool("parse-only", false, "Parse flags and exit (self-test)")
	flag.Parse()

	// Collect repeatable --trusted-key flags from raw args (flag pkg only captures last occurrence)
	var keyHexs []string
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--trusted-key=") {
			keyHexs = append(keyHexs, strings.TrimPrefix(arg, "--trusted-key="))
		} else if arg == "--trusted-key" && i+1 < len(args) {
			keyHexs = append(keyHexs, args[i+1])
			i++ // skip the value
		}
	}
	if *trustedKeyHex != "" {
		keyHexs = append(keyHexs, *trustedKeyHex)
	}

	for _, hk := range keyHexs {
		b, err := hex.DecodeString(strings.TrimSpace(hk))
		if err != nil || len(b) != ed25519.PublicKeySize || d2note.EsClaveCero(b) {
			fmt.Fprintf(os.Stderr, "FAIL: invalid --trusted-key %q (must be 64 hex chars, 32 bytes, non-zero)\n", hk)
			os.Exit(2)
		}
		trustedKeys = append(trustedKeys, b)
	}

	if *trustedPolicyPath != "" {
		p, err := d2note.CargarPolicy(*trustedPolicyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: cannot load --trusted-policy %q: %v\n", *trustedPolicyPath, err)
			os.Exit(2)
		}
		trustedPolicy = p
	}

	if *parseOnly {
		fmt.Fprintf(os.Stderr, "OK: %d trusted key(s), policy=%v\n", len(trustedKeys), trustedPolicy != nil)
		return
	}

	runMCPStdio()
}

// runMCPStdio implements the MCP protocol over stdio (JSON-RPC 2.0, one message per line).
func runMCPStdio() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 16*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		resp := handleMCPMessage([]byte(line))
		if resp != nil {
			out, _ := json.Marshal(resp)
			fmt.Println(string(out))
		}
	}
}

// ---------------------------------------------------------------
// MCP message handling
// ---------------------------------------------------------------

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id,omitempty"`
	Result  interface{} `json:"result,omitempty"`
	Error   *mcpError   `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const (
	mcpParseError     = -32700
	mcpInvalidRequest = -32600
	mcpMethodNotFound = -32601
	mcpInvalidParams  = -32602
	mcpInternalError  = -32603
)

func handleMCPMessage(raw []byte) *mcpResponse {
	var req mcpRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &mcpResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error:   &mcpError{Code: mcpParseError, Message: "Parse error"},
		}
	}

	id := interface{}(nil)
	if len(req.ID) > 0 {
		var rawID interface{}
		if err := json.Unmarshal(req.ID, &rawID); err == nil {
			id = rawID
		} else {
			id = string(req.ID)
		}
	}

	switch req.Method {
	case "initialize":
		return &mcpResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]interface{}{
					"tools": map[string]interface{}{},
				},
				"serverInfo": map[string]interface{}{
					"name":    "zerotrust-mcp-server",
					"version": "1.0.0",
				},
			},
		}

	case "notifications/initialized":
		return nil

	case "tools/list":
		return &mcpResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]interface{}{
				"tools": []interface{}{
					toolVerifyD2Spec(),
					toolVerifyEvidencePackSpec(),
					toolExplainVerdictSpec(),
				},
			},
		}

	case "tools/call":
		return handleToolCall(id, req.Params)

	default:
		return &mcpResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &mcpError{Code: mcpMethodNotFound, Message: "Method not found: " + req.Method},
		}
	}
}

// ---------------------------------------------------------------
// Tool specs
// ---------------------------------------------------------------

func toolVerifyD2Spec() map[string]interface{} {
	return map[string]interface{}{
		"name": "verify_d2",
		"description": "Ejecuta verificación offline D2/C2SP sobre un bundle/checkpoint. " +
			"Fail-closed: sin claves de confianza nunca devuelve OK/0.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"bundle_dir": map[string]interface{}{
					"type":        "string",
					"description": "Directorio del bundle (contiene checkpoint.json, root.bin, checkpoint.note)",
				},
				"witness_keys_dir": map[string]interface{}{
					"type":        "string",
					"description": "Directorio con archivos .hex de claves públicas testigo (opcional)",
				},
				"policy_file": map[string]interface{}{
					"type":        "string",
					"description": "Archivo de política JSON adicional (opcional; se fusiona con trusted keys del servidor)",
				},
				"allow_unverified": map[string]interface{}{
					"type":        "boolean",
					"description": "Si true y no hay claves, devuelve UNVERIFIED (salida ≠ 0) en lugar de FAIL",
					"default":     false,
				},
				"json": map[string]interface{}{
					"type":        "boolean",
					"description": "Siempre true: la salida es JSON estructurado",
					"default":     true,
				},
			},
			"required": []string{"bundle_dir"},
		},
	}
}

func toolVerifyEvidencePackSpec() map[string]interface{} {
	return map[string]interface{}{
		"name":        "verify_evidence_pack",
		"description": "Ejecuta verificación de Evidence Pack con sello de retención Ed25519. Fail-closed.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"pack_dir": map[string]interface{}{
					"type":        "string",
					"description": "Directorio del paquete de evidencia (contiene manifest.json) o path al archivo manifest",
				},
				"policy_file": map[string]interface{}{
					"type":        "string",
					"description": "Archivo de política JSON con receipt_keys (opcional; se fusiona con trusted keys del servidor)",
				},
				"trust_keys_dir": map[string]interface{}{
					"type":        "string",
					"description": "Directorio con archivos .hex de claves de confianza (opcional)",
				},
				"allow_unverified": map[string]interface{}{
					"type":        "boolean",
					"description": "Si true y no hay claves de confianza, devuelve UNVERIFIED (salida ≠ 0)",
					"default":     false,
				},
				"json": map[string]interface{}{
					"type":        "boolean",
					"description": "Siempre true: la salida es JSON estructurado",
					"default":     true,
				},
			},
			"required": []string{"pack_dir"},
		},
	}
}

func toolExplainVerdictSpec() map[string]interface{} {
	return map[string]interface{}{
		"name":        "explain_verdict",
		"description": "Traduce un código de salida o estado de ZeroTrust a lenguaje natural.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"exit_code": map[string]interface{}{
					"type":        "integer",
					"description": "Código de salida de verify-d2 / verify-evidence-pack",
				},
				"status": map[string]interface{}{
					"type":        "string",
					"description": "Estado: OK, UNVERIFIED, FAIL",
				},
			},
			"oneOf": []interface{}{
				map[string]interface{}{"required": []string{"exit_code"}},
				map[string]interface{}{"required": []string{"status"}},
			},
		},
	}
}

// ---------------------------------------------------------------
// Tool call dispatcher
// ---------------------------------------------------------------

type toolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func handleToolCall(id interface{}, params json.RawMessage) *mcpResponse {
	var call toolCall
	if err := json.Unmarshal(params, &call); err != nil {
		return errorResponse(id, mcpInvalidParams, "invalid tools/call params: "+err.Error())
	}

	switch call.Name {
	case "verify_d2":
		return toolVerifyD2(id, call.Arguments)
	case "verify_evidence_pack":
		return toolVerifyEvidencePack(id, call.Arguments)
	case "explain_verdict":
		return toolExplainVerdict(id, call.Arguments)
	default:
		return errorResponse(id, mcpMethodNotFound, "unknown tool: "+call.Name)
	}
}

func errorResponse(id interface{}, code int, msg string) *mcpResponse {
	return &mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &mcpError{Code: code, Message: msg},
	}
}

func toolResult(id interface{}, result map[string]interface{}) *mcpResponse {
	return &mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
}

// ---------------------------------------------------------------
// Policy assembly: server trusted keys + optional model-provided sources
// ---------------------------------------------------------------

func buildPolicyFromSources(policyFile string, witnessKeysDir string) (*d2note.Policy, error) {
	var p *d2note.Policy
	if trustedPolicy != nil {
		p = &d2note.Policy{
			LogVkeys:    append([]d2note.LogVkey{}, trustedPolicy.LogVkeys...),
			Witnesses:   append([]d2note.WitnessPolicy{}, trustedPolicy.Witnesses...),
			ReceiptKeys: append([][]byte{}, trustedPolicy.ReceiptKeys...),
		}
	} else {
		p = &d2note.Policy{}
	}

	// Add server's standalone trusted keys as ReceiptKeys
	for _, k := range trustedKeys {
		hexKey := hex.EncodeToString(k)
		seen := false
		for _, existing := range p.ReceiptKeys {
			if hex.EncodeToString(existing) == hexKey {
				seen = true
				break
			}
		}
		if !seen {
			p.ReceiptKeys = append(p.ReceiptKeys, append([]byte(nil), k...))
		}
	}

	// Merge optional model-provided policy file
	if policyFile != "" {
		modelPolicy, err := d2note.CargarPolicy(policyFile)
		if err != nil {
			return nil, fmt.Errorf("policy file invalid: %w", err)
		}
		for _, lv := range modelPolicy.LogVkeys {
			p.LogVkeys = append(p.LogVkeys, lv)
		}
		for _, w := range modelPolicy.Witnesses {
			p.Witnesses = append(p.Witnesses, w)
		}
		for _, rk := range modelPolicy.ReceiptKeys {
			hexKey := hex.EncodeToString(rk)
			seen := false
			for _, existing := range p.ReceiptKeys {
				if hex.EncodeToString(existing) == hexKey {
					seen = true
					break
				}
			}
			if !seen {
				p.ReceiptKeys = append(p.ReceiptKeys, append([]byte(nil), rk...))
			}
		}
	}

	// Merge optional model-provided witness_keys_dir (also used for verify-evidence-pack as trust_keys_dir)
	if witnessKeysDir != "" {
		witnessKeys, err := d2note.LeerClavesWitness(witnessKeysDir)
		if err != nil {
			return nil, fmt.Errorf("witness-keys dir not readable: %w", err)
		}
		p = d2note.MergeWitnessKeysIntoPolicy(p, witnessKeys)
	}

	return p, nil
}

func keysProvided(policy *d2note.Policy) bool {
	if policy == nil {
		return len(trustedKeys) > 0
	}
	return len(policy.LogVkeys) > 0 || len(policy.Witnesses) > 0 || len(policy.ReceiptKeys) > 0 || len(trustedKeys) > 0
}

// ---------------------------------------------------------------
// verify_d2 tool implementation
// ---------------------------------------------------------------

type verifyD2Params struct {
	BundleDir       string `json:"bundle_dir"`
	WitnessKeysDir  string `json:"witness_keys_dir,omitempty"`
	PolicyFile      string `json:"policy_file,omitempty"`
	AllowUnverified bool   `json:"allow_unverified,omitempty"`
	JSON            bool   `json:"json,omitempty"`
}

func toolVerifyD2(id interface{}, args json.RawMessage) *mcpResponse {
	var p verifyD2Params
	if err := json.Unmarshal(args, &p); err != nil {
		return errorResponse(id, mcpInvalidParams, "invalid verify_d2 arguments: "+err.Error())
	}
	if p.BundleDir == "" {
		return errorResponse(id, mcpInvalidParams, "bundle_dir is required")
	}

	policy, err := buildPolicyFromSources(p.PolicyFile, p.WitnessKeysDir)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"details":   err.Error(),
			"message":   err.Error(),
		})
	}

	kp := keysProvided(policy)

	// Read bundle files
	cpJSONPath := filepath.Join(p.BundleDir, "checkpoint.json")
	rootBinPath := filepath.Join(p.BundleDir, "root.bin")
	notePath := filepath.Join(p.BundleDir, "checkpoint.note")

	cpData, err := os.ReadFile(cpJSONPath)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 3,
			"details":   "checkpoint.json not readable: " + err.Error(),
			"message":   "checkpoint.json not readable: " + err.Error(),
		})
	}

	var cpJSON struct {
		Root      string `json:"root"`
		TreeSize  uint64 `json:"tree_size"`
		LeafIndex uint64 `json:"leaf_index"`
	}
	if err := json.Unmarshal(cpData, &cpJSON); err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"details":   "checkpoint.json invalid JSON: " + err.Error(),
			"message":   "checkpoint.json invalid JSON: " + err.Error(),
		})
	}

	rootBin, err := os.ReadFile(rootBinPath)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 3,
			"details":   "root.bin not readable: " + err.Error(),
			"message":   "root.bin not readable: " + err.Error(),
		})
	}
	if len(rootBin) != 32 {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"details":   "root.bin must be exactly 32 bytes",
			"message":   "root.bin must be exactly 32 bytes",
		})
	}

	noteRaw, err := os.ReadFile(notePath)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 3,
			"details":   "checkpoint.note not readable: " + err.Error(),
			"message":   "checkpoint.note not readable: " + err.Error(),
		})
	}

	normalized := d2note.NormalizarLineEndings(string(noteRaw))
	note, err := d2note.ParseNotaD2(normalized)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"details":   err.Error(),
			"message":   err.Error(),
		})
	}

	if note.IsLegacy {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 17,
			"origin":    note.Origin,
			"legacy":    true,
			"details":   "legacy origin " + note.Origin + " is not witnessed (D2 not applicable)",
			"message":   "legacy origin " + note.Origin + " is not witnessed (D2 not applicable)",
		})
	}

	// Verify root against JSON
	if err := d2note.VerificarRootContraJSON(note, rootBin, cpJSON.TreeSize); err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 10,
			"origin":    note.Origin,
			"details":   err.Error(),
			"message":   err.Error(),
		})
	}

	// Verify leaf index
	if err := d2note.LeafIndexValido(cpJSON.LeafIndex, cpJSON.TreeSize); err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"origin":    note.Origin,
			"details":   err.Error(),
			"message":   err.Error(),
		})
	}

	// Verify bundle artifacts (Merkle + receipt + TSA)
	bundleRes, bCode, bErr := d2note.VerifyBundleArtifacts(p.BundleDir, cpJSON.LeafIndex, cpJSON.TreeSize, note.Root, policy.TrustedReceiptKeys())
	if bErr != nil {
		return toolResult(id, map[string]interface{}{
			"ok":               false,
			"status":           "FAIL",
			"exit_code":        bCode,
			"origin":           note.Origin,
			"details":          bErr.Error(),
			"message":          bErr.Error(),
			"merkle_verified":  bundleRes.MerkleVerified,
			"receipt_verified": bundleRes.ReceiptVerified,
			"tsa_status":       bundleRes.TSAStatus,
		})
	}

	// Read signature lines from note (line 4 = blank separator, lines 5+ = signatures)
	lines := strings.Split(normalized, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var sigLines []string
	if len(lines) > 3 {
		sigLines = lines[3:]
	}

	// Process signatures
	if err := d2note.ProcesarFirmas(note, sigLines, policy); err != nil {
		code := classifyError(err.Error())
		return toolResult(id, map[string]interface{}{
			"ok":           false,
			"status":       "FAIL",
			"exit_code":    code,
			"origin":       note.Origin,
			"details":      err.Error(),
			"message":      err.Error(),
			"cosignatures": note.CosignaturasDistintas(),
			"verified":     note.CosignaturasVerificadas(),
			"log_verified": note.LogSignatureVerified,
		})
	}

	// Verify quorum
	veredicto, code, err := d2note.VerificarQuorum(note, policy, note.LogSignatureVerified, kp, p.AllowUnverified)
	if err != nil {
		if code == 0 {
			code = classifyError(err.Error())
		}
		return toolResult(id, map[string]interface{}{
			"ok":               false,
			"status":           "FAIL",
			"exit_code":        code,
			"origin":           note.Origin,
			"tree_size":        note.TreeSize,
			"root":             hex.EncodeToString(note.Root),
			"cosignatures":     note.CosignaturasDistintas(),
			"verified":         note.CosignaturasVerificadas(),
			"log_verified":     note.LogSignatureVerified,
			"merkle_verified":  bundleRes.MerkleVerified,
			"receipt_verified": bundleRes.ReceiptVerified,
			"tsa_status":       bundleRes.TSAStatus,
			"details":          err.Error(),
			"message":          err.Error(),
		})
	}

	status := "OK"
	ok := true
	if strings.HasPrefix(veredicto, "UNVERIFIED:") {
		status = "UNVERIFIED"
		ok = false
	}

	return toolResult(id, map[string]interface{}{
		"ok":               ok,
		"status":           status,
		"exit_code":        code,
		"origin":           note.Origin,
		"tree_size":        note.TreeSize,
		"root":             hex.EncodeToString(note.Root),
		"cosignatures":     note.CosignaturasDistintas(),
		"verified":         note.CosignaturasVerificadas(),
		"log_verified":     note.LogSignatureVerified,
		"merkle_verified":  bundleRes.MerkleVerified,
		"receipt_verified": bundleRes.ReceiptVerified,
		"tsa_status":       bundleRes.TSAStatus,
		"details":          veredicto,
		"message":          veredicto,
	})
}

func classifyError(msg string) int {
	switch {
	case strings.Contains(msg, "log checkpoint signature required") ||
		strings.Contains(msg, "log signature required but no log key"):
		return 18
	case strings.Contains(msg, "log signature invalid") ||
		strings.Contains(msg, "key_id mismatch") ||
		strings.Contains(msg, "root differs"):
		return 10
	case strings.Contains(msg, "at least 2 witness cosignatures") ||
		strings.Contains(msg, "needs at least 2 witness cosignatures") ||
		strings.Contains(msg, "trust keys required"):
		return 17
	case strings.Contains(msg, "invalid D2 signature line") ||
		strings.Contains(msg, "blank line") ||
		strings.Contains(msg, "not base64") ||
		strings.Contains(msg, "does not match origin"):
		return 4
	default:
		return 17
	}
}

// ---------------------------------------------------------------
// verify_evidence_pack tool implementation
// ---------------------------------------------------------------

type verifyEvidencePackParams struct {
	PackDir         string `json:"pack_dir"`
	PolicyFile      string `json:"policy_file,omitempty"`
	TrustKeysDir    string `json:"trust_keys_dir,omitempty"`
	AllowUnverified bool   `json:"allow_unverified,omitempty"`
	JSON            bool   `json:"json,omitempty"`
}

func toolVerifyEvidencePack(id interface{}, args json.RawMessage) *mcpResponse {
	var p verifyEvidencePackParams
	if err := json.Unmarshal(args, &p); err != nil {
		return errorResponse(id, mcpInvalidParams, "invalid verify_evidence_pack arguments: "+err.Error())
	}
	if p.PackDir == "" {
		return errorResponse(id, mcpInvalidParams, "pack_dir is required")
	}

	policy, err := buildPolicyFromSources(p.PolicyFile, p.TrustKeysDir)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"details":   err.Error(),
			"message":   err.Error(),
		})
	}

	// Resolve manifest path: pack_dir can be a directory or a file
	manifestPath := p.PackDir
	info, statErr := os.Stat(manifestPath)
	if statErr == nil && info.IsDir() {
		found := false
		for _, name := range []string{"manifest.json", "evidence-pack.json"} {
			candidate := filepath.Join(manifestPath, name)
			if _, err := os.Stat(candidate); err == nil {
				manifestPath = candidate
				found = true
				break
			}
		}
		if !found {
			return toolResult(id, map[string]interface{}{
				"ok":        false,
				"status":    "FAIL",
				"exit_code": 3,
				"details":   "manifest.json not found in evidence pack directory",
				"message":   "manifest.json not found in evidence pack directory",
			})
		}
	}

	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 3,
			"details":   "manifest not readable: " + err.Error(),
			"message":   "manifest not readable: " + err.Error(),
		})
	}

	manifest, seal, canon, err := d2note.ParseEvidencePackDocument(raw)
	if err != nil {
		return toolResult(id, map[string]interface{}{
			"ok":        false,
			"status":    "FAIL",
			"exit_code": 4,
			"details":   err.Error(),
			"message":   err.Error(),
		})
	}

	// Check for separate retentionSeal.json in pack dir
	if info, statErr := os.Stat(p.PackDir); statErr == nil && info.IsDir() {
		if sealRaw, readErr := os.ReadFile(filepath.Join(p.PackDir, "retentionSeal.json")); readErr == nil {
			var fileSeal d2note.EvidencePackSeal
			if jsonErr := json.Unmarshal(sealRaw, &fileSeal); jsonErr != nil {
				return toolResult(id, map[string]interface{}{
					"ok":        false,
					"status":    "FAIL",
					"exit_code": 4,
					"details":   "invalid retentionSeal.json: " + jsonErr.Error(),
					"message":   "invalid retentionSeal.json: " + jsonErr.Error(),
				})
			}
			seal = &fileSeal
		}
	}

	trustedKeys := policy.TrustedReceiptKeys()
	verdict := d2note.VerifyEvidencePackStrict(manifest, seal, canon, trustedKeys, p.AllowUnverified)

	return toolResult(id, map[string]interface{}{
		"ok":                     verdict.OK,
		"status":                 verdict.Status,
		"exit_code":              verdict.ExitCode,
		"system_id":              verdict.SystemID,
		"system_version":         verdict.SystemVersion,
		"retention_class":        verdict.RetentionClass,
		"compliance_count":       verdict.ComplianceCount,
		"envelope_count":         verdict.EnvelopeCount,
		"test_report_count":      verdict.TestReportCount,
		"out_of_envelope_count":  verdict.OutOfEnvelopeCount,
		"retention_seal_receipt": verdict.RetentionSealReceipt,
		"warnings":               verdict.Warnings,
		"errors":                 verdict.Errors,
		"details": func() string {
			if len(verdict.Errors) > 0 {
				return strings.Join(verdict.Errors, "; ")
			}
			if len(verdict.Warnings) > 0 {
				return strings.Join(verdict.Warnings, "; ")
			}
			return verdict.Status
		}(),
		"message": func() string {
			if verdict.OK {
				return "OK: evidence pack verified (" + verdict.SystemID + "@" + verdict.SystemVersion + ")"
			}
			if verdict.Status == "UNVERIFIED" {
				return "UNVERIFIED: " + strings.Join(verdict.Errors, "; ")
			}
			return "FAIL: " + strings.Join(verdict.Errors, "; ")
		}(),
	})
}

// ---------------------------------------------------------------
// explain_verdict tool implementation
// ---------------------------------------------------------------

type explainVerdictParams struct {
	ExitCode *int    `json:"exit_code,omitempty"`
	Status   *string `json:"status,omitempty"`
}

func toolExplainVerdict(id interface{}, args json.RawMessage) *mcpResponse {
	var p explainVerdictParams
	if err := json.Unmarshal(args, &p); err != nil {
		return errorResponse(id, mcpInvalidParams, "invalid explain_verdict arguments: "+err.Error())
	}

	var explanation string
	if p.ExitCode != nil {
		explanation = explainExitCode(*p.ExitCode)
	} else if p.Status != nil {
		explanation = explainStatus(*p.Status)
	} else {
		return errorResponse(id, mcpInvalidParams, "either exit_code or status is required")
	}

	return toolResult(id, map[string]interface{}{
		"explanation": explanation,
	})
}

func explainExitCode(code int) string {
	switch code {
	case 0:
		return "OK: La verificación se completó exitosamente. El checkpoint es válido y todas las firmas criptográficas verificaron correctamente."
	case 2:
		return "USAGE: Error de argumentos o flags CLI. Verifique los parámetros de entrada."
	case 3:
		return "READ: Error de lectura de archivo o directorio. Verifique que el bundle, checkpoint.json, root.bin o checkpoint.note existan y sean legibles."
	case 4:
		return "FORMAT: Error de formato. checkpoint.note truncado, base64 no canónico, faltante separador, prefijo distinto a '— ', o leaf_index >= tree_size."
	case 10:
		return "CRYPTO: Error criptográfico o de integridad. Firma de log inválida, key_id mismatch, root difiere de root.bin, o sello de retención inválido."
	case 17:
		return "QUORUM: Quórum insuficiente. Menos de 2 cosignaturas verificadas, mismo operador, fail-open con claves provistas, o origen legacy nexus-zt.tlog/v1/. Nunca es OK/0 sin claves de confianza."
	case 18:
		return "POLICY: Incumplimiento de política. LogVkey declarado pero falta firma de log, o retentionSeal no confiable por política."
	default:
		return fmt.Sprintf("Código de salida %d no documentado en el contrato ZeroTrust D2/C2SP.", code)
	}
}

func explainStatus(status string) string {
	switch status {
	case "OK":
		return "OK: Verificación exitosa. El checkpoint es válido."
	case "UNVERIFIED":
		return "UNVERIFIED: No se pudo verificar debido a falta de claves de confianza. Estado explícito, nunca OK/0 sin claves."
	case "FAIL":
		return "FAIL: La verificación falló. Consulte el código de salida para detalles del error."
	default:
		return fmt.Sprintf("Estado '%s' no reconocido. Estados válidos: OK, UNVERIFIED, FAIL.", status)
	}

}
