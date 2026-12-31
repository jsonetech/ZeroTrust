package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

type Manifest struct {
	Origin        string      `json:"origin"`
	TreeSize      uint64      `json:"tree_size"`
	LeafIndex     uint64      `json:"leaf_index"`
	RootHex       string      `json:"root_hex"`
	RootB64       string      `json:"root_b64"`
	CanonicalText string      `json:"canonical_text"`
	Keys          Keys        `json:"keys"`
	Cases         []TestCase  `json:"cases"`
}

type Keys struct {
	LogOrigin       string `json:"log_origin"`
	LogKeyIDHex     string `json:"log_key_id_hex"`
	LogPubHex       string `json:"log_pub_hex"`
	WitnessEd1Pub   string `json:"witness_ed1_pub_hex"`
	WitnessEd2Pub   string `json:"witness_ed2_pub_hex"`
	WitnessEd2B64   string `json:"witness_ed2_pub_b64"`
	WitnessMLPubHex string `json:"witness_ml_pub_hex"`
	WitnessMLKeyID  string `json:"witness_ml_key_id_hex"`
}

type TestCase struct {
	ID           string      `json:"id"`
	Description  string      `json:"description"`
	NoteText     string      `json:"note_text"`
	Policy       *PolicyData `json:"policy,omitempty"`
	KeysProvided    bool        `json:"keys_provided"`
	AllowUnverified bool        `json:"allow_unverified,omitempty"`
	ExpectOK        bool        `json:"expect_ok"`
	ExpectStatus    string      `json:"expect_status"` // "OK", "UNVERIFIED", "FAIL"
	ExpectExit   int         `json:"expect_exit"`   // unified CLI exit code
	ExpectLegacy bool        `json:"expect_legacy,omitempty"`
}

type PolicyData struct {
	PolicyVersion uint32        `json:"policy_version"`
	Logs          []LogEntry    `json:"logs"`
	Witnesses     []WitnessData `json:"witnesses"`
}

type LogEntry struct {
	Origin    string `json:"origin"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

type WitnessData struct {
	Name     string `json:"name"`
	Operator string `json:"operator"`
	VKey     string `json:"vkey"`
}

func deterministicEd25519(seedPrefix, label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte(seedPrefix + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

func deterministicMLDSA44(seedPrefix string) (*mldsa.PrivateKey, error) {
	seed := sha256.Sum256([]byte(seedPrefix + "w-mldsa"))
	return mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:])
}

func makeNote(origin string, treeSize uint64, rootB64 string, sigLines []string, crlf bool) string {
	sep := "\n"
	if crlf {
		sep = "\r\n"
	}
	s := fmt.Sprintf("%s%s%d%s%s%s", origin, sep, treeSize, sep, rootB64, sep)
	if len(sigLines) == 0 {
		return s
	}
	s += sep
	for _, l := range sigLines {
		s += l + sep
	}
	return s
}

func makeEd25519Cosig(wid string, pub ed25519.PublicKey, priv ed25519.PrivateKey, ts uint64, canonical []byte) (string, []byte) {
	keyID := d2note.DerivarKeyID(wid, 0x04, pub)
	tsBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBytes, ts)
	msg := d2note.ConstruirMensajeCosignatura(ts, canonical)
	sig := ed25519.Sign(priv, msg)
	payload := make([]byte, 0, 76)
	payload = append(payload, keyID...)
	payload = append(payload, tsBytes...)
	payload = append(payload, sig...)
	return "— " + wid + " " + base64.StdEncoding.EncodeToString(payload), payload
}

func main() {
	seedFlag := flag.String("seed", "", "optional 64-char hex seed for deterministic Ed25519 + ML-DSA-44 vector/anchor generation")
	variantsFlag := flag.Int("variants", 1, "number of deterministic variants per run when -seed is set (must be >= 1)")
	outFlag := flag.String("out", filepath.Join("testdata", "vectors"), "output directory for manifest.json")
	flag.Parse()

	if *variantsFlag < 1 {
		panic("-variants must be >= 1")
	}

	seedPrefix := "zerotrust-d2-vector-"
	var seedBytes []byte
	if *seedFlag != "" {
		decoded, err := hex.DecodeString(*seedFlag)
		if err != nil || len(decoded) != 32 {
			panic("-seed must be a 64-character lowercase hex string (32 bytes)")
		}
		seedBytes = decoded
		seedPrefix = "zerotrust-d2-seed-" + *seedFlag + "-"
	}

	const baseVectorTS uint64 = 1735140000
	vectorTS := baseVectorTS
	treeSize := uint64(12)
	leafIndex := uint64(5)

	root := make([]byte, 32)
	if len(seedBytes) == 32 {
		r := sha256.Sum256(append(append([]byte(nil), seedBytes...), []byte(":root")...))
		copy(root, r[:])
		treeSize = 1 + uint64(binary.BigEndian.Uint32(r[:4])%4096)
		leafIndex = uint64(binary.BigEndian.Uint32(r[4:8])) % treeSize
		vectorTS = baseVectorTS + uint64(binary.BigEndian.Uint32(r[8:12])%86400)
	} else {
		for i := range root {
			root[i] = byte(0x30 + i)
		}
	}
	rootHex := hex.EncodeToString(root)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + rootHex
	canonical := fmt.Sprintf("%s\n%d\n%s\n", origin, treeSize, rootB64)
	canonBytes := []byte(canonical)
	cosigMsg := d2note.ConstruirMensajeCosignatura(vectorTS, canonBytes)

	logPub, logPriv := deterministicEd25519(seedPrefix, "log")
	logKeyID := d2note.DerivarKeyID(origin, 0x01, logPub)
	logSig := ed25519.Sign(logPriv, canonBytes)
	logPayload := append(append([]byte(nil), logKeyID...), logSig...)
	logLine := "— " + origin + " " + base64.StdEncoding.EncodeToString(logPayload)

	badLogPayload := append([]byte(nil), logPayload...)
	badLogPayload[len(badLogPayload)-1] ^= 0xFF
	badLogLine := "— " + origin + " " + base64.StdEncoding.EncodeToString(badLogPayload)

	w1Pub, w1Priv := deterministicEd25519(seedPrefix, "w-ed1")
	w1Line, w1Payload := makeEd25519Cosig("w-ed1", w1Pub, w1Priv, vectorTS, canonBytes)
	w1BadPayload := append([]byte(nil), w1Payload...)
	w1BadPayload[len(w1BadPayload)-1] ^= 0xFF
	w1BadLine := "— w-ed1 " + base64.StdEncoding.EncodeToString(w1BadPayload)
	w1BadKidPayload := append([]byte(nil), w1Payload...)
	w1BadKidPayload[0] ^= 0xFF
	w1BadKidLine := "— w-ed1 " + base64.StdEncoding.EncodeToString(w1BadKidPayload)
	w1BadTsPayload := append([]byte(nil), w1Payload...)
	w1BadTsPayload[11] ^= 0x01
	w1BadTsLine := "— w-ed1 " + base64.StdEncoding.EncodeToString(w1BadTsPayload)

	w2Pub, w2Priv := deterministicEd25519(seedPrefix, "w-ed2")
	w2Line, w2Payload := makeEd25519Cosig("w-ed2", w2Pub, w2Priv, vectorTS, canonBytes)
	w2BadPayload := append([]byte(nil), w2Payload...)
	w2BadPayload[len(w2BadPayload)-1] ^= 0xFF
	w2BadLine := "— w-ed2 " + base64.StdEncoding.EncodeToString(w2BadPayload)

	w3Pub, w3Priv := deterministicEd25519(seedPrefix, "w-ed3")
	_, w3Payload := makeEd25519Cosig("w-ed3", w3Pub, w3Priv, vectorTS, canonBytes)
	w3BadPayload := append([]byte(nil), w3Payload...)
	w3BadPayload[len(w3BadPayload)-1] ^= 0xFF
	w3BadLine := "— w-ed3 " + base64.StdEncoding.EncodeToString(w3BadPayload)

	// Real ML-DSA-44 keypair (FIPS 204) via Go 1.27 crypto/mldsa.
	// Deterministic when -seed is provided (Z4), suitable for secret anchors.
	var mlPriv *mldsa.PrivateKey
	var err error
	if len(seedBytes) == 32 {
		mlPriv, err = deterministicMLDSA44(seedPrefix)
	} else {
		mlPriv, err = mldsa.GenerateKey(mldsa.MLDSA44())
	}
	if err != nil {
		panic(err)
	}
	mlPub := mlPriv.PublicKey().Bytes()
	var mlSig []byte
	if len(seedBytes) == 32 {
		mlSig, err = mlPriv.SignDeterministic(cosigMsg, nil)
	} else {
		mlSig, err = mlPriv.Sign(nil, cosigMsg, nil)
	}
	if err != nil {
		panic(err)
	}
	mlTsBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(mlTsBytes, vectorTS)
	mlKeyID := d2note.DerivarKeyID("w-mldsa", 0x06, mlPub)
	mlPayload := append(append(append([]byte(nil), mlKeyID...), mlTsBytes...), mlSig...)
	mlLine := "— w-mldsa " + base64.StdEncoding.EncodeToString(mlPayload)

	badMLPayload := append([]byte(nil), mlPayload...)
	badMLPayload[len(badMLPayload)-1] ^= 0xFF
	badMLLine := "— w-mldsa " + base64.StdEncoding.EncodeToString(badMLPayload)

	fullPolicy := &PolicyData{
		PolicyVersion: 1,
		Logs: []LogEntry{{
			Origin:    origin,
			KeyID:     hex.EncodeToString(logKeyID),
			PublicKey: hex.EncodeToString(logPub),
		}},
		Witnesses: []WitnessData{
			{Name: "w-ed1", Operator: "org-a", VKey: hex.EncodeToString(w1Pub)},
			{Name: "w-ed2", Operator: "org-b", VKey: base64.StdEncoding.EncodeToString(w2Pub)},
			{Name: "w-mldsa", Operator: "org-c", VKey: hex.EncodeToString(mlPub)},
		},
	}

	noLogPolicy := &PolicyData{
		PolicyVersion: 1,
		Logs:          []LogEntry{},
		Witnesses:     fullPolicy.Witnesses,
	}

	sameOpPolicy := &PolicyData{
		PolicyVersion: 1,
		Logs:          []LogEntry{},
		Witnesses: []WitnessData{
			{Name: "w-ed1", Operator: "same-org", VKey: hex.EncodeToString(w1Pub)},
			{Name: "w-ed2", Operator: "same-org", VKey: hex.EncodeToString(w2Pub)},
		},
	}

	b2BypassPolicy := &PolicyData{
		PolicyVersion: 1,
		Logs:          []LogEntry{},
		Witnesses: []WitnessData{
			{Name: "w-ed1", Operator: "org-a", VKey: hex.EncodeToString(w1Pub)},
			{Name: "w-ed2", Operator: "org-a", VKey: hex.EncodeToString(w2Pub)},
			{Name: "w-ed3", Operator: "org-b", VKey: hex.EncodeToString(w3Pub)},
		},
	}

	customOrigin := "mi-empresa/log-1"
	customCanon := []byte(fmt.Sprintf("%s\n%d\n%s\n", customOrigin, treeSize, rootB64))
	cw1Line, _ := makeEd25519Cosig("w-ed1", w1Pub, w1Priv, vectorTS, customCanon)
	cw2Line, _ := makeEd25519Cosig("w-ed2", w2Pub, w2Priv, vectorTS, customCanon)

	cases := []TestCase{
		{
			ID:           "T1_ed25519_quorum_ok",
			Description:  "2 Ed25519 witnesses from distinct operators verify with base64 C2SP vkey (S1)",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1Line, w2Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     true,
			ExpectStatus: "OK",
			ExpectExit:   0,
		},
		{
			ID:           "T2_mldsa44_plus_ed25519_ok",
			Description:  "1 real ML-DSA-44 (FIPS 204, 2432B payload) + 1 Ed25519 verify quorum",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{mlLine, w1Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     true,
			ExpectStatus: "OK",
			ExpectExit:   0,
		},
		{
			ID:           "T3_mldsa44_tampered_fail",
			Description:  "Tampered ML-DSA-44 signature drops verified count to 1 -> quorum fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{badMLLine, w1Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "T4_no_keys_fail",
			Description:  "2 cosignatures present, no trust keys provided -> strict FAIL exit 17",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1Line, w2Line}, false),
			Policy:       nil,
			KeysProvided: false,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:              "A3_allow_unverified_unverified",
			Description:     "2 cosignatures with no trust keys and --allow-unverified -> UNVERIFIED exit 17 (never OK/0)",
			NoteText:        makeNote(origin, treeSize, rootB64, []string{w1Line, w2Line}, false),
			Policy:          nil,
			KeysProvided:    false,
			AllowUnverified: true,
			ExpectOK:        false,
			ExpectStatus:    "UNVERIFIED",
			ExpectExit:      17,
		},
		{
			ID:           "A3_zero_cosigs_no_keys_fail",
			Description:  "2 fake all-zero 76B cosignature payloads, no trust keys -> strict FAIL exit 17",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{"— w-ed1 " + base64.StdEncoding.EncodeToString(make([]byte, 76)), "— w-ed2 " + base64.StdEncoding.EncodeToString(make([]byte, 76))}, false),
			Policy:       nil,
			KeysProvided: false,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "A3_zero_cosigs_with_keys_fail",
			Description:  "2 fake all-zero 76B cosignature payloads with policy keys -> key_id mismatch crypto FAIL exit 10",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{"— w-ed1 " + base64.StdEncoding.EncodeToString(make([]byte, 76)), "— w-ed2 " + base64.StdEncoding.EncodeToString(make([]byte, 76))}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   10,
		},
		{
			ID:           "T5_security_fail_open_fixed",
			Description:  "2 cosignatures with keys provided, none verify -> FAIL exit 17",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1BadLine, w2BadLine}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "T6_legacy_origin",
			Description:  "Legacy origin nexus-zt.tlog/v1/ parsed as legacy, not witnessed",
			NoteText:     "nexus-zt.tlog/v1/abc\n1\n" + rootB64 + "\n-- w1 sig\n",
			Policy:       nil,
			KeysProvided: false,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
			ExpectLegacy: true,
		},
		{
			ID:           "T7_missing_separator",
			Description:  "Signature lines without blank separator -> format fail",
			NoteText:     origin + "\n12\n" + rootB64 + "\n" + w1Line + "\n" + w2Line + "\n",
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   4,
		},
		{
			ID:           "T8_bad_prefix_dashdash",
			Description:  "Signature line with '-- ' instead of em-dash -> format fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{"-- w-ed1 " + base64.StdEncoding.EncodeToString(w1Payload)}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   4,
		},
		{
			ID:           "T9_duplicate_witness_id",
			Description:  "Duplicate witness_id counts only once -> quorum fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1Line, w1Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "T10_no_signatures",
			Description:  "Canonical body only -> quorum fail",
			NoteText:     canonical,
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "T11_crlf_line_endings",
			Description:  "CRLF note with valid Ed25519 + ML-DSA-44 quorum -> OK",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{mlLine, w1Line}, true),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     true,
			ExpectStatus: "OK",
			ExpectExit:   0,
		},
		{
			ID:           "B1_log_sig_required_missing",
			Description:  "Policy declares LogVkey but note omits log signature -> policy fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1Line, w2Line}, false),
			Policy:       fullPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   18,
		},
		{
			ID:           "B1_log_sig_valid_ok",
			Description:  "Policy declares LogVkey and log signature verifies -> OK",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{logLine, w1Line, w2Line}, false),
			Policy:       fullPolicy,
			KeysProvided: true,
			ExpectOK:     true,
			ExpectStatus: "OK",
			ExpectExit:   0,
		},
		{
			ID:           "B1b_log_sig_invalid",
			Description:  "Policy declares LogVkey and log signature is tampered -> crypto fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{badLogLine, w1Line, w2Line}, false),
			Policy:       fullPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   10,
		},
		{
			ID:           "B2_same_operator_fail",
			Description:  "Two distinct witness_ids sharing same operator count as 1 -> quorum fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1Line, w2Line}, false),
			Policy:       sameOpPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "B3_custom_origin_ok",
			Description:  "Custom non-legacy origin accepted with valid quorum -> OK",
			NoteText:     makeNote(customOrigin, treeSize, rootB64, []string{cw1Line, cw2Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     true,
			ExpectStatus: "OK",
			ExpectExit:   0,
		},
		{
			ID:           "SEC1_b2_bypass_invalid_second_operator_fail",
			Description:  "w1(org-a,valid) + w2(org-a,valid) + w3(org-b,invalid) must FAIL quorum (only 1 verified operator)",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1Line, w2Line, w3BadLine}, false),
			Policy:       b2BypassPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "SEC2_key_id_mismatch_fail",
			Description:  "Valid Ed25519 signature bytes with tampered key_id prefix -> crypto fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1BadKidLine, w2Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   10,
		},
		{
			ID:           "SEC3_tampered_timestamp_fail",
			Description:  "Valid Ed25519 signature with modified timestamp byte -> quorum fail",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{w1BadTsLine, w2Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "SEC4_log_sig_does_not_inflate_witness_count",
			Description:  "Without policy, 1 log sig (0x01) + 1 witness cosig (0x04) must FAIL quorum",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{logLine, w1Line}, false),
			Policy:       nil,
			KeysProvided: false,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   17,
		},
		{
			ID:           "SEC5_raw_64b_ed25519_rejected",
			Description:  "Legacy 64-byte raw 0x04 payload rejected under canonical 76B D2 wire spec",
			NoteText:     makeNote(origin, treeSize, rootB64, []string{"— w-ed1 " + base64.StdEncoding.EncodeToString(make([]byte, 64)), w2Line}, false),
			Policy:       noLogPolicy,
			KeysProvided: true,
			ExpectOK:     false,
			ExpectStatus: "FAIL",
			ExpectExit:   4,
		},
	}

	manifest := Manifest{
		Origin:        origin,
		TreeSize:      treeSize,
		LeafIndex:     leafIndex,
		RootHex:       rootHex,
		RootB64:       rootB64,
		CanonicalText: canonical,
		Keys: Keys{
			LogOrigin:       origin,
			LogKeyIDHex:     hex.EncodeToString(logKeyID),
			LogPubHex:       hex.EncodeToString(logPub),
			WitnessEd1Pub:   hex.EncodeToString(w1Pub),
			WitnessEd2Pub:   hex.EncodeToString(w2Pub),
			WitnessEd2B64:   base64.StdEncoding.EncodeToString(w2Pub),
			WitnessMLPubHex: hex.EncodeToString(mlPub),
			WitnessMLKeyID:  hex.EncodeToString(mlKeyID),
		},
		Cases: cases,
	}

	outDir := *outFlag
	if err := os.MkdirAll(outDir, 0755); err != nil {
		panic(err)
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		panic(err)
	}
	outPath := filepath.Join(outDir, "manifest.json")
	if err := os.WriteFile(outPath, append(data, '\n'), 0644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote %s with %d cases (variants=%d)\n", outPath, len(cases), *variantsFlag)
}
