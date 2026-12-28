package d2note

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReceiptV12Domain is the domain separation prefix signed by NexusZT Ed25519 receipts.
const ReceiptV12Domain = "nexus-acp/receipt/v1.2\x00"

// ReceiptEnvelope mirrors NexusZT's receipt.envelope.json schema.
type ReceiptEnvelope struct {
	Alg           string `json:"alg"`
	Kid           string `json:"kid"`
	PayloadSHA256 string `json:"payloadSha256"`
	PublicKeyHex  string `json:"publicKeyHex"`
	SignatureHex  string `json:"signatureHex"`
}

// BundleVerification summarizes optional artifact checks performed on a bundle directory.
type BundleVerification struct {
	MerkleVerified  bool
	ReceiptVerified bool
	TSAStatus       string // "", "absent", "present_unverified"
}

// MerkleLeafHash computes RFC 9162 leaf hash SHA-256(0x00 || leaf).
func MerkleLeafHash(leaf []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// MerkleNodeHash computes RFC 9162 internal node hash SHA-256(0x01 || left || right).
func MerkleNodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// VerifyInclusionRFC9162 checks an RFC 9162 §2.1.3.2 Merkle inclusion proof.
func VerifyInclusionRFC9162(leaf []byte, leafIndex, treeSize uint64, proof [][32]byte, expectedRoot [32]byte) bool {
	if treeSize == 0 || leafIndex >= treeSize {
		return false
	}
	fn := leafIndex
	sn := treeSize - 1
	r := MerkleLeafHash(leaf)
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if (fn&1) == 1 || fn == sn {
			r = MerkleNodeHash(p, r)
			for fn != 0 && (fn&1) == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = MerkleNodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == expectedRoot
}

// ParseInclusionProof parses inclusion-proof.txt (one 64-char lowercase hex hash per line).
func ParseInclusionProof(raw string) ([][32]byte, error) {
	lines := strings.Split(NormalizarLineEndings(raw), "\n")
	var proof [][32]byte
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) != 64 || !isLowercaseHex(line) {
			return nil, errors.New("inclusion-proof.txt contains non-64-char lowercase hex sibling")
		}
		b, err := hex.DecodeString(line)
		if err != nil || len(b) != 32 {
			return nil, errors.New("inclusion-proof.txt sibling decode failed")
		}
		var hash [32]byte
		copy(hash[:], b)
		proof = append(proof, hash)
	}
	return proof, nil
}

func isLowercaseHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// RebuildSignedReceiptLeaf reconstructs canonical_strict(SignedReceipt) from the envelope and canonical receipt.
func RebuildSignedReceiptLeaf(env ReceiptEnvelope, receiptCanonical []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(`{"alg":"`)
	buf.WriteString(env.Alg)
	buf.WriteString(`","kid":"`)
	buf.WriteString(env.Kid)
	buf.WriteString(`","payloadSha256":"`)
	buf.WriteString(env.PayloadSHA256)
	buf.WriteString(`","publicKeyHex":"`)
	buf.WriteString(env.PublicKeyHex)
	buf.WriteString(`","receipt":`)
	buf.Write(receiptCanonical)
	buf.WriteString(`,"signatureHex":"`)
	buf.WriteString(env.SignatureHex)
	buf.WriteString(`"}`)
	return buf.Bytes()
}

// IsTrustedEd25519Key reports whether pk matches one of the caller-supplied trust anchors.
func IsTrustedEd25519Key(pk []byte, trusted [][]byte) bool {
	if len(pk) != ed25519.PublicKeySize || len(trusted) == 0 {
		return false
	}
	for _, k := range trusted {
		if bytes.Equal(k, pk) {
			return true
		}
	}
	return false
}

// VerifyReceiptEnvelope validates receipt.envelope.json against receipt.canonical.json
// and requires publicKeyHex to match a caller-supplied trust key (A3-2).
func VerifyReceiptEnvelope(envRaw, receiptCanonical []byte, trustedKeys [][]byte) (ReceiptEnvelope, error) {
	var env ReceiptEnvelope
	if err := json.Unmarshal(envRaw, &env); err != nil {
		return env, fmt.Errorf("receipt.envelope.json invalid JSON: %w", err)
	}
	if env.Alg != "Ed25519" {
		return env, fmt.Errorf("receipt.envelope.json alg must be Ed25519, got %q", env.Alg)
	}
	if len(env.Kid) != 16 || !isLowercaseHex(env.Kid) {
		return env, errors.New("receipt.envelope.json kid must be 16 lowercase hex characters")
	}
	if len(env.PayloadSHA256) != 64 || !isLowercaseHex(env.PayloadSHA256) {
		return env, errors.New("receipt.envelope.json payloadSha256 must be 64 lowercase hex characters")
	}
	if len(env.PublicKeyHex) != 64 || !isLowercaseHex(env.PublicKeyHex) {
		return env, errors.New("receipt.envelope.json publicKeyHex must be 64 lowercase hex characters")
	}
	if len(env.SignatureHex) != 128 || !isLowercaseHex(env.SignatureHex) {
		return env, errors.New("receipt.envelope.json signatureHex must be 128 lowercase hex characters")
	}

	actualHash := sha256.Sum256(receiptCanonical)
	actualHashHex := hex.EncodeToString(actualHash[:])
	if actualHashHex != env.PayloadSHA256 {
		return env, fmt.Errorf("receipt.canonical.json hash %s differs from envelope payloadSha256 %s", actualHashHex, env.PayloadSHA256)
	}

	pubKey, err := hex.DecodeString(env.PublicKeyHex)
	if err != nil || len(pubKey) != ed25519.PublicKeySize || EsClaveCero(pubKey) {
		return env, errors.New("receipt.envelope.json publicKeyHex is invalid or all-zero")
	}
	if len(trustedKeys) == 0 {
		return env, errors.New("receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)")
	}
	if !IsTrustedEd25519Key(pubKey, trustedKeys) {
		return env, errors.New("receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys")
	}
	pubHash := sha256.Sum256(pubKey)
	expectedKid := hex.EncodeToString(pubHash[:8])
	if expectedKid != env.Kid {
		return env, fmt.Errorf("receipt.envelope.json kid %s differs from SHA-256(publicKey)[:8] %s", env.Kid, expectedKid)
	}

	sig, err := hex.DecodeString(env.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return env, errors.New("receipt.envelope.json signatureHex decode failed")
	}
	msg := make([]byte, len(ReceiptV12Domain)+len(receiptCanonical))
	copy(msg, ReceiptV12Domain)
	copy(msg[len(ReceiptV12Domain):], receiptCanonical)
	if !ed25519.Verify(ed25519.PublicKey(pubKey), msg, sig) {
		return env, errors.New("receipt Ed25519 signature invalid")
	}
	return env, nil
}

// VerifyBundleArtifacts verifies optional receipt signature, Merkle inclusion proof, and TSA token presence.
// Returns (result, exitCode, err); exitCode is 0 on success, 4 format, 10 crypto, 18 policy (untrusted receipt key).
func VerifyBundleArtifacts(bundleDir string, leafIndex, treeSize uint64, root []byte, trustedKeys [][]byte) (BundleVerification, int, error) {
	var res BundleVerification
	if len(root) != 32 {
		return res, 4, errors.New("bundle root must be 32 bytes")
	}
	var rootArr [32]byte
	copy(rootArr[:], root)

	envPath := filepath.Join(bundleDir, "receipt.envelope.json")
	recPath := filepath.Join(bundleDir, "receipt.canonical.json")
	leafPath := filepath.Join(bundleDir, "receipt.leaf.canonical.json")
	proofPath := filepath.Join(bundleDir, "inclusion-proof.txt")

	hasEnv := fileExists(envPath)
	hasRec := fileExists(recPath)
	hasLeaf := fileExists(leafPath)
	hasProof := fileExists(proofPath)

	var rebuiltLeaf []byte
	if hasEnv || hasRec {
		if !hasEnv || !hasRec {
			return res, 4, errors.New("bundle must contain both receipt.envelope.json and receipt.canonical.json")
		}
		envRaw, err := os.ReadFile(envPath)
		if err != nil {
			return res, 3, fmt.Errorf("receipt.envelope.json not readable: %w", err)
		}
		recRaw, err := os.ReadFile(recPath)
		if err != nil {
			return res, 3, fmt.Errorf("receipt.canonical.json not readable: %w", err)
		}
		env, err := VerifyReceiptEnvelope(envRaw, recRaw, trustedKeys)
		if err != nil {
			code := 10
			msg := err.Error()
			if strings.Contains(msg, "invalid JSON") || strings.Contains(msg, "must be ") {
				code = 4
			} else if strings.Contains(msg, "not trusted") || strings.Contains(msg, "no trust keys provided") {
				code = 18
			}
			return res, code, err
		}
		rebuiltLeaf = RebuildSignedReceiptLeaf(env, recRaw)
		res.ReceiptVerified = true
	}

	if hasLeaf || hasProof {
		if !hasProof {
			return res, 4, errors.New("bundle has receipt.leaf.canonical.json without inclusion-proof.txt")
		}
		var leafBytes []byte
		if hasLeaf {
			var err error
			leafBytes, err = os.ReadFile(leafPath)
			if err != nil {
				return res, 3, fmt.Errorf("receipt.leaf.canonical.json not readable: %w", err)
			}
			if rebuiltLeaf != nil && !bytes.Equal(rebuiltLeaf, leafBytes) {
				return res, 10, errors.New("rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json")
			}
		} else if rebuiltLeaf != nil {
			leafBytes = rebuiltLeaf
		} else {
			return res, 4, errors.New("bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope")
		}

		proofRaw, err := os.ReadFile(proofPath)
		if err != nil {
			return res, 3, fmt.Errorf("inclusion-proof.txt not readable: %w", err)
		}
		proof, err := ParseInclusionProof(string(proofRaw))
		if err != nil {
			return res, 4, err
		}
		if !VerifyInclusionRFC9162(leafBytes, leafIndex, treeSize, proof, rootArr) {
			return res, 10, errors.New("Merkle inclusion proof verification failed")
		}
		res.MerkleVerified = true
	}

	tsaStatus, tsaCode, tsaErr := verifyBundleTSATokens(bundleDir, root)
	if tsaErr != nil {
		return res, tsaCode, tsaErr
	}
	res.TSAStatus = tsaStatus

	return res, 0, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
