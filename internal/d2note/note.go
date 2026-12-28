package d2note

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// PolicyFormatError marca errores de formato/esquema/duplicados al cargar policy.json (exit 4).
type PolicyFormatError struct {
	Msg string
}

func (e *PolicyFormatError) Error() string { return e.Msg }

// CheckpointNote representa una nota de checkpoint D2 parseada.
type CheckpointNote struct {
	Origin                 string
	TreeSize               uint64
	Root                   []byte // 32 bytes
	CanonicalText          []byte // <origin>\n<tree_size>\n<root_b64>\n
	LogSignature           *LogSignature
	LogSignatureVerified   bool
	Cosignatures           []Cosignature
	IsLegacy               bool
	OperatorsDistinctCount int
	VerifiedOperatorsCount int
}

// LogSignature representa una firma de log (tipo 0x01).
type LogSignature struct {
	WitnessID string // debe ser igual a Origin
	KeyID     []byte // 4 bytes
	Signature []byte // 64 bytes
}

// Cosignature representa una cosignatura de testigo (tipo 0x04 o 0x06).
type Cosignature struct {
	WitnessID string
	Type      byte   // 0x04 Ed25519, 0x06 ML-DSA-44
	KeyID     []byte // 4 bytes (0x01, 0x04 y 0x06)
	Timestamp []byte // 8 bytes big-endian (0x04 y 0x06)
	Signature []byte // 64 bytes (0x04) o 2420 bytes (0x06, FIPS 204)
	Payload   []byte // payload completo decodado
	Verified  bool   // true cuando la firma 0x04 o 0x06 verifica criptográficamente
}

// LogVkey representa la clave de checkpoint de un log, declarada en política.
type LogVkey struct {
	Origin    string
	KeyID     []byte // 4 bytes
	PublicKey []byte // 32 bytes Ed25519
}

// WitnessPolicy asocia un witness_id con su operador y su clave pública.
type WitnessPolicy struct {
	Name      string
	Operator  string
	PublicKey []byte // 32 bytes Ed25519
}

// Policy es el conjunto de anclas de confianza del verificador.
type Policy struct {
	LogVkeys    []LogVkey
	Witnesses   []WitnessPolicy
	ReceiptKeys [][]byte // Ed25519 keys trusted to sign receipts and evidence-pack seals
}

// TrustedReceiptKeys devuelve las claves Ed25519 de confianza para recibos y sellos.
// Incluye claves explícitas receipt_keys, claves de log y claves de testigo de 32 bytes.
func (p *Policy) TrustedReceiptKeys() [][]byte {
	if p == nil {
		return nil
	}
	var out [][]byte
	seen := make(map[string]bool)
	add := func(pk []byte) {
		if len(pk) != ed25519.PublicKeySize || EsClaveCero(pk) {
			return
		}
		hexKey := hex.EncodeToString(pk)
		if seen[hexKey] {
			return
		}
		seen[hexKey] = true
		out = append(out, append([]byte(nil), pk...))
	}
	for _, k := range p.ReceiptKeys {
		add(k)
	}
	for _, lg := range p.LogVkeys {
		add(lg.PublicKey)
	}
	for _, w := range p.Witnesses {
		add(w.PublicKey)
	}
	return out
}

// LogVkeyForOrigin busca la clave de log declarada para el origen dado.
func (p *Policy) LogVkeyForOrigin(origin string) *LogVkey {
	for i := range p.LogVkeys {
		if p.LogVkeys[i].Origin == origin {
			return &p.LogVkeys[i]
		}
	}
	return nil
}

// OperatorForWitness devuelve el operador de un witness_id, o "" si no está declarado.
func (p *Policy) OperatorForWitness(wid string) string {
	for i := range p.Witnesses {
		if p.Witnesses[i].Name == wid {
			return p.Witnesses[i].Operator
		}
	}
	return ""
}

// WitnessPublicKey devuelve la clave pública de un witness_id, o nil si no está declarado.
func (p *Policy) WitnessPublicKey(wid string) []byte {
	for i := range p.Witnesses {
		if p.Witnesses[i].Name == wid {
			return p.Witnesses[i].PublicKey
		}
	}
	return nil
}

var (
	errTruncated   = errors.New("checkpoint.note is truncated")
	errNoSeparator = errors.New("checkpoint.note requires a blank line before the signature lines")
	errNoCosigs    = func(n int) error {
		return errors.New("checkpoint.note needs at least 2 witness cosignatures, found " + itoa(uint64(n)))
	}
	errVerifiedQuorum = func(n int) error {
		return errors.New("at least 2 witness cosignatures must verify with witness-keys, verified " + itoa(uint64(n)))
	}
	errRootMismatch = errors.New("checkpoint.note root differs from root.bin")
)

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// NormalizarLineEndings convierte \r\n a \n y elimina \r sueltos.
func NormalizarLineEndings(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return text
}

// ParseNotaD2 parsea el texto completo de una nota D2 y devuelve la estructura.
// Devuelve error si el formato es inválido.
func ParseNotaD2(text string) (*CheckpointNote, error) {
	text = NormalizarLineEndings(text)

	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	if len(lines) < 3 {
		return nil, errTruncated
	}

	note := &CheckpointNote{}
	origin := lines[0]
	treeSizeStr := lines[1]
	rootB64 := lines[2]

	// Validar origin (B3: aceptar cualquier origen declarado en política;
	// si no hay política, se acepta cualquier origen no-legacy).
	if strings.HasPrefix(origin, "nexus-zt.tlog/v1/") {
		note.IsLegacy = true
		note.Origin = origin
		return note, nil // S3: legacy se acepta y se marca; no es un error de parseo.
	}
	note.Origin = origin

	// Validar tree_size (decimal u64 canónico)
	if treeSizeStr == "" {
		return nil, errors.New("checkpoint.note tree_size is empty")
	}
	for _, c := range treeSizeStr {
		if c < '0' || c > '9' {
			return nil, errors.New("checkpoint.note tree_size is not a decimal u64")
		}
	}
	if len(treeSizeStr) > 1 && treeSizeStr[0] == '0' {
		return nil, errors.New("checkpoint.note tree_size has leading zeros")
	}
	treeSize, err := strconv.ParseUint(treeSizeStr, 10, 64)
	if err != nil {
		return nil, errors.New("checkpoint.note tree_size overflows uint64")
	}
	note.TreeSize = treeSize

	// Validar root_b64 (base64 RFC 4648 con padding, 32 bytes)
	rootBytes, err := DecodificarPayload(rootB64)
	if err != nil {
		return nil, errors.New("checkpoint.note root_b64 is not valid base64: " + err.Error())
	}
	if len(rootBytes) != 32 {
		return nil, errors.New("checkpoint.note root_b64 does not decode to 32 bytes")
	}
	note.Root = rootBytes

	// Cuerpo canónico
	note.CanonicalText = []byte(origin + "\n" + treeSizeStr + "\n" + rootB64 + "\n")

	return note, nil
}

// ValidarCuerpoCanonico valida las 3 primeras líneas (origin, tree_size, root_b64).
func ValidarCuerpoCanonico(lines []string) (*CheckpointNote, error) {
	if len(lines) < 3 {
		return nil, errTruncated
	}
	text := strings.Join(lines, "\n") + "\n"
	return ParseNotaD2(text)
}

// ProcesarFirmas procesa las líneas de firma a partir de la línea 4.
// lines incluye la línea 4 (separador) y siguientes. policy provee las claves
// de testigo y la clave de log para verificar la firma del log (B1).
func ProcesarFirmas(note *CheckpointNote, lines []string, policy *Policy) error {
	if len(lines) == 0 {
		return nil // Nota sin firmas: estructuralmente válida, sin quórum
	}

	// Línea 4 debe estar vacía (separador) si hay firmas.
	if strings.TrimSpace(lines[0]) != "" {
		return errNoSeparator
	}

	// Índices de claves de testigo por witness_id (hex o base64 C2SP, S1).
	witnessKeys := make(map[string][]byte)
	if policy != nil {
		for i := range policy.Witnesses {
			witnessKeys[policy.Witnesses[i].Name] = policy.Witnesses[i].PublicKey
		}
	}

	seenWitnesses := make(map[string]bool)
	seenOperators := make(map[string]bool)
	verifiedOperators := make(map[string]bool)
	seenLogSig := false

	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if line == "" {
			return errors.New("blank line inside signature section")
		}

		runes := []rune(line)
		if len(runes) < 2 || runes[0] != EmDash || runes[1] != ' ' {
			return errors.New("invalid D2 signature line '" + line + "'")
		}

		resto := string(runes[2:])
		idx := strings.Index(resto, " ")
		if idx < 0 {
			return errors.New("invalid D2 signature line '" + line + "'")
		}
		wid := resto[:idx]
		b64 := resto[idx+1:]

		if err := ValidarWitnessID(wid); err != nil {
			return errors.New("invalid D2 signature line '" + line + "'")
		}

		payload, err := DecodificarPayload(b64)
		if err != nil {
			return errors.New("signature payload of " + wid + " is not base64: " + err.Error())
		}

		typ, err := TipoDePayload(payload)
		if err != nil {
			return errors.New("invalid D2 signature line '" + line + "'")
		}

		switch typ {
		case 0x01: // Log signature (key_id[4] || sig[64]); NEVER counted as a witness cosignature.
			if wid != note.Origin {
				return errors.New("log signature witness_id does not match origin")
			}
			if seenLogSig {
				continue
			}
			seenLogSig = true

			keyID := payload[0:4]
			// B1: verificar key_id (sobre pubkey[32]) y la firma del log cuando hay política.
			if policy != nil {
				logVkey := policy.LogVkeyForOrigin(note.Origin)
				if logVkey == nil {
					return errors.New("log signature required but no log key declared in policy for origin " + note.Origin)
				}
				expectedKeyID := DerivarKeyID(wid, 0x01, logVkey.PublicKey)
				if !ValidarKeyID(keyID, expectedKeyID) {
					return errors.New("log signature key_id mismatch for origin " + note.Origin)
				}
				if _, verr := VerificarEd25519(wid, payload[4:68], note.CanonicalText, logVkey.PublicKey); verr != nil {
					return verr
				}
				if !VerificarEd25519Result(wid, payload[4:68], note.CanonicalText, logVkey.PublicKey) {
					return errors.New("log signature invalid for origin " + note.Origin)
				}
				note.LogSignatureVerified = true
			}

			note.LogSignature = &LogSignature{
				WitnessID: wid,
				KeyID:     keyID,
				Signature: payload[4:68],
			}

		case 0x04: // Ed25519 cosignature (key_id[4] || timestamp_be[8] || sig[64])
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true
			op := wid
			if policy != nil {
				if declared := policy.OperatorForWitness(wid); declared != "" {
					op = declared
				}
			}
			seenOperators[op] = true

			keyID := payload[0:4]
			tsBytes := payload[4:12]
			ts := binary.BigEndian.Uint64(tsBytes)
			sig := payload[12:76]
			msg := ConstruirMensajeCosignatura(ts, note.CanonicalText)

			var verified bool
			if pubKey, ok := witnessKeys[wid]; ok {
				expectedKeyID := DerivarKeyID(wid, 0x04, pubKey)
				if !ValidarKeyID(keyID, expectedKeyID) {
					return errors.New("cosignature key_id mismatch for " + wid)
				}
				v, verr := VerificarEd25519(wid, sig, msg, pubKey)
				if verr != nil {
					return verr
				}
				verified = v
			}
			// B2 FIX: only add operator to verifiedOperators AFTER cryptographic verification passes.
			if verified {
				verifiedOperators[op] = true
			}

			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID: wid,
				Type:      0x04,
				KeyID:     keyID,
				Timestamp: tsBytes,
				Signature: sig,
				Payload:   payload,
				Verified:  verified,
			})

		case 0x06: // ML-DSA-44 cosignature (FIPS 204: key_id[4] || timestamp_be[8] || sig[2420])
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true
			op := wid
			if policy != nil {
				if declared := policy.OperatorForWitness(wid); declared != "" {
					op = declared
				}
			}
			seenOperators[op] = true

			keyID := payload[0:4]
			tsBytes := payload[4:12]
			ts := binary.BigEndian.Uint64(tsBytes)
			sig := payload[12 : 12+MLDSA44SignatureSize]
			msg := ConstruirMensajeCosignatura(ts, note.CanonicalText)

			verified := false
			if pubKey, ok := witnessKeys[wid]; ok {
				expectedKeyID := DerivarKeyID(wid, 0x06, pubKey)
				if !ValidarKeyID(keyID, expectedKeyID) {
					return errors.New("cosignature key_id mismatch for " + wid)
				}
				okSig, verr := VerificarMLDSA44(wid, sig, msg, pubKey)
				if verr != nil {
					return verr
				}
				verified = okSig
			}
			// B2 FIX: only add operator to verifiedOperators AFTER cryptographic verification passes.
			if verified {
				verifiedOperators[op] = true
			}

			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID: wid,
				Type:      0x06,
				KeyID:     keyID,
				Timestamp: tsBytes,
				Signature: sig,
				Payload:   payload,
				Verified:  verified,
			})
		}
	}

	// B2: quorum strictly by distinct operators from witness cosignatures (never 0x01).
	note.OperatorsDistinctCount = len(seenOperators)
	note.VerifiedOperatorsCount = len(verifiedOperators)

	return nil
}

// VerificarEd25519Result verifica una firma Ed25519 y devuelve true solo si es válida.
func VerificarEd25519Result(witnessID string, signature []byte, message []byte, publicKey []byte) bool {
	v, _ := VerificarEd25519(witnessID, signature, message, publicKey)
	return v
}

// CosignaturasDistintas devuelve el número de operadores distintos entre las cosignaturas 0x04/0x06 (B2).
func (n *CheckpointNote) CosignaturasDistintas() int {
	if n.OperatorsDistinctCount > 0 || len(n.Cosignatures) == 0 {
		return n.OperatorsDistinctCount
	}
	seen := make(map[string]bool)
	for _, c := range n.Cosignatures {
		if c.Type == 0x04 || c.Type == 0x06 {
			seen[c.WitnessID] = true
		}
	}
	return len(seen)
}

// CosignaturasVerificadas devuelve el número de operadores distintos con cosignaturas verificadas (B2).
func (n *CheckpointNote) CosignaturasVerificadas() int {
	return n.VerifiedOperatorsCount
}

// LeerClavesWitness lee todos los archivos .hex del directorio de claves de testigo.
// Normaliza CRLF→LF en el contenido. Archivos no .hex o inválidos se ignoran.
func LeerClavesWitness(dir string) (map[string][]byte, error) {
	claves := make(map[string][]byte)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range entries {
		if f.IsDir() {
			continue
		}
		if !strings.HasSuffix(f.Name(), ".hex") {
			continue
		}
		wid := strings.TrimSuffix(f.Name(), ".hex")
		contenido, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			continue
		}
		hexStr := strings.ReplaceAll(string(contenido), "\r\n", "\n")
		hexStr = strings.ReplaceAll(hexStr, "\r", "")
		hexStr = strings.ReplaceAll(hexStr, "\n", "")
		hexStr = strings.TrimSpace(hexStr)
		keyBytes, err := ClavePublicaWitnessDesdeHexOBase64(hexStr)
		if err != nil {
			continue // archivo inválido: ignorar
		}
		claves[wid] = keyBytes
	}
	return claves, nil
}

// MergeWitnessKeysIntoPolicy adds witness key files as trust anchors without mutating policy.
func MergeWitnessKeysIntoPolicy(policy *Policy, witnessKeys map[string][]byte) *Policy {
	if len(witnessKeys) == 0 {
		return policy
	}
	merged := &Policy{}
	if policy != nil {
		merged.LogVkeys = append(merged.LogVkeys, policy.LogVkeys...)
		merged.Witnesses = append(merged.Witnesses, policy.Witnesses...)
		merged.ReceiptKeys = append(merged.ReceiptKeys, policy.ReceiptKeys...)
	}
	existing := make(map[string]bool, len(merged.Witnesses))
	for _, w := range merged.Witnesses {
		existing[w.Name] = true
	}
	for wid, pk := range witnessKeys {
		if existing[wid] {
			continue
		}
		merged.Witnesses = append(merged.Witnesses, WitnessPolicy{
			Name:      wid,
			Operator:  wid,
			PublicKey: pk,
		})
	}
	return merged
}

// policyJSON es la forma serializada de la política de confianza.
type policyJSON struct {
	PolicyVersion uint32 `json:"policy_version"`
	Logs          []struct {
		Origin    string `json:"origin"`
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	} `json:"logs"`
	Witnesses []struct {
		Name     string `json:"name"`
		Operator string `json:"operator"`
		VKey     string `json:"vkey"`
	} `json:"witnesses"`
	ReceiptKeys []string `json:"receipt_keys"`
}

// CargarPolicy lee un archivo de política JSON y devuelve una *Policy.
// Las claves (public_key y vkey) aceptan hex (64 chars) o base64 C2SP (S1).
func CargarPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pj policyJSON
	if err := json.Unmarshal(data, &pj); err != nil {
		return nil, &PolicyFormatError{Msg: "invalid policy JSON: " + err.Error()}
	}
	p := &Policy{}
	seenLogs := make(map[string]bool)
	for _, lg := range pj.Logs {
		if lg.Origin == "" {
			return nil, &PolicyFormatError{Msg: "log origin must not be empty"}
		}
		if seenLogs[lg.Origin] {
			return nil, &PolicyFormatError{Msg: "duplicate log origin in policy: " + lg.Origin}
		}
		seenLogs[lg.Origin] = true
		pk, err := ClavePublicaDesdeHexOBase64(lg.PublicKey)
		if err != nil {
			return nil, &PolicyFormatError{Msg: "log public_key for " + lg.Origin + ": " + err.Error()}
		}
		if EsClaveCero(pk) {
			return nil, &PolicyFormatError{Msg: "log public_key for " + lg.Origin + " must not be all zeros"}
		}
		keyID, err := hex.DecodeString(lg.KeyID)
		if err != nil || len(keyID) != 4 {
			return nil, &PolicyFormatError{Msg: "log key_id for " + lg.Origin + " must be 4 hex bytes"}
		}
		expectedKeyID := DerivarKeyID(lg.Origin, 0x01, pk)
		if !ValidarKeyID(keyID, expectedKeyID) {
			return nil, &PolicyFormatError{Msg: "log key_id for " + lg.Origin + " does not match public_key"}
		}
		p.LogVkeys = append(p.LogVkeys, LogVkey{
			Origin:    lg.Origin,
			KeyID:     keyID,
			PublicKey: pk,
		})
	}
	seenWitnessNames := make(map[string]bool)
	seenWitnessKeys := make(map[string]bool)
	for _, w := range pj.Witnesses {
		if w.Name == "" {
			return nil, &PolicyFormatError{Msg: "witness name must not be empty"}
		}
		if seenWitnessNames[w.Name] {
			return nil, &PolicyFormatError{Msg: "duplicate witness name in policy: " + w.Name}
		}
		seenWitnessNames[w.Name] = true
		pk, err := ClavePublicaWitnessDesdeHexOBase64(w.VKey)
		if err != nil {
			return nil, &PolicyFormatError{Msg: "witness vkey for " + w.Name + ": " + err.Error()}
		}
		if EsClaveCero(pk) {
			return nil, &PolicyFormatError{Msg: "witness vkey for " + w.Name + " must not be all zeros"}
		}
		pkHex := hex.EncodeToString(pk)
		if seenWitnessKeys[pkHex] {
			return nil, &PolicyFormatError{Msg: "duplicate witness public key in policy for " + w.Name}
		}
		seenWitnessKeys[pkHex] = true
		p.Witnesses = append(p.Witnesses, WitnessPolicy{
			Name:      w.Name,
			Operator:  w.Operator,
			PublicKey: pk,
		})
	}
	for _, raw := range pj.ReceiptKeys {
		pk, err := ClavePublicaDesdeHexOBase64(raw)
		if err != nil || EsClaveCero(pk) {
			return nil, &PolicyFormatError{Msg: "invalid receipt_keys entry: " + raw}
		}
		p.ReceiptKeys = append(p.ReceiptKeys, pk)
	}
	return p, nil
}
