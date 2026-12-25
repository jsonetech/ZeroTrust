package d2note

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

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
	KeyID     []byte // 4 bytes (para 0x04 y 0x06)
	Timestamp []byte // 8 bytes big-endian (solo 0x06)
	Signature []byte // 64 bytes (0x04) o 102 bytes (0x06)
	Payload   []byte // payload completo decodado
	Verified  bool   // solo para 0x04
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
	LogVkeys  []LogVkey
	Witnesses []WitnessPolicy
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
	var treeSize uint64
	for _, c := range treeSizeStr {
		treeSize = treeSize*10 + uint64(c-'0')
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
		case 0x01: // Log signature
			if wid != note.Origin {
				return errors.New("log signature witness_id does not match origin")
			}
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true

			// B1: verificar la firma del log con la clave declarada en política.
			if policy != nil {
				logVkey := policy.LogVkeyForOrigin(note.Origin)
				if logVkey == nil {
					return errors.New("log signature required but no log key declared in policy for origin " + note.Origin)
				}
				if _, verr := VerificarEd25519(wid, payload[4:68], note.CanonicalText, logVkey.PublicKey); verr != nil {
					return verr
				}
				if !VerificarEd25519Result(wid, payload[4:68], note.CanonicalText, logVkey.PublicKey) {
					return errors.New("log signature invalid for origin " + note.Origin)
				}
				note.LogSignatureVerified = true
			}

			keyID := DerivarKeyID(wid, 0x01, []byte(note.Origin)) // key_id del log sobre el origen (nombre)
			note.LogSignature = &LogSignature{
				WitnessID: wid,
				KeyID:     keyID,
				Signature: payload[4:68],
			}
			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID: wid,
				Type:      0x01,
				KeyID:     keyID,
				Signature: payload[4:68],
				Payload:   payload,
			})

		case 0x04: // Ed25519 cosignature
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true
			if policy != nil {
				op := policy.OperatorForWitness(wid)
				if op != "" {
					seenOperators[op] = true
				}
			}

			var verified bool
			if pubKey, ok := witnessKeys[wid]; ok {
				v, verr := VerificarEd25519(wid, payload, note.CanonicalText, pubKey)
				if verr != nil {
					return verr
				}
				verified = v
			}

			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID: wid,
				Type:      0x04,
				KeyID:     nil,
				Signature: payload[0:64],
				Payload:   payload,
				Verified:  verified,
			})

		case 0x06: // ML-DSA-44 cosignature
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true
			if policy != nil {
				op := policy.OperatorForWitness(wid)
				if op != "" {
					seenOperators[op] = true
				}
				// Verificar ML-DSA-44 matemáticamente (FIPS 204).
				if pubKey := policy.WitnessPublicKey(wid); pubKey != nil {
					if ok, verr := VerificarMLDSA44(wid, payload[12:114], note.CanonicalText, pubKey); verr != nil {
						return verr
					} else if ok {
						// Mark as verified for quorum counting.
						// We need to update the Cosignature after appending.
					}
				}
			}
			sig := payload[12:114]
			verified := false
			if policy != nil {
				if pubKey := policy.WitnessPublicKey(wid); pubKey != nil {
					if ok, _ := VerificarMLDSA44(wid, sig, note.CanonicalText, pubKey); ok {
						verified = true
					}
				}
			}
			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID:  wid,
				Type:       0x06,
				KeyID:      payload[0:4],
				Timestamp:  payload[4:12],
				Signature:  sig,
				Payload:    payload,
				Verified:   verified,
			})
		}
	}

	// B2: quorum por operadores distintos, no por witness_ids.
	if policy != nil && len(seenOperators) > 0 {
		note.OperatorsDistinctCount = len(seenOperators)
	} else {
		note.OperatorsDistinctCount = len(seenWitnesses)
	}

	return nil
}

// VerificarEd25519Result verifica una firma Ed25519 y devuelve true solo si es válida.
func VerificarEd25519Result(witnessID string, signature []byte, message []byte, publicKey []byte) bool {
	v, _ := VerificarEd25519(witnessID, signature, message, publicKey)
	return v
}

// CosignaturasDistintas devuelve el número de operadores distintos entre las cosignaturas (B2).
func (n *CheckpointNote) CosignaturasDistintas() int {
	if n.OperatorsDistinctCount > 0 {
		return n.OperatorsDistinctCount
	}
	seen := make(map[string]bool)
	count := 0
	for _, c := range n.Cosignatures {
		if !seen[c.WitnessID] {
			seen[c.WitnessID] = true
			count++
		}
	}
	return count
}

// CosignaturasVerificadas devuelve el número de cosignaturas Ed25519 verificadas con operadores distintos (B2).
func (n *CheckpointNote) CosignaturasVerificadas() int {
	seen := make(map[string]bool)
	count := 0
	for _, c := range n.Cosignatures {
		if c.Type == 0x04 && c.Verified && !seen[c.WitnessID] {
			seen[c.WitnessID] = true
			count++
		}
	}
	return count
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
		keyBytes, err := ClavePublicaDesdeHex(hexStr)
		if err != nil {
			continue // archivo inválido: ignorar
		}
		claves[wid] = keyBytes
	}
	return claves, nil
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
		return nil, err
	}
	p := &Policy{}
	for _, lg := range pj.Logs {
		pk, err := ClavePublicaDesdeHexOBase64(lg.PublicKey)
		if err != nil {
			return nil, errors.New("log public_key for " + lg.Origin + ": " + err.Error())
		}
		keyID, err := hex.DecodeString(lg.KeyID)
		if err != nil || len(keyID) != 4 {
			return nil, errors.New("log key_id for " + lg.Origin + " must be 4 hex bytes")
		}
		p.LogVkeys = append(p.LogVkeys, LogVkey{
			Origin:    lg.Origin,
			KeyID:     keyID,
			PublicKey: pk,
		})
	}
	for _, w := range pj.Witnesses {
		pk, err := ClavePublicaDesdeHexOBase64(w.VKey)
		if err != nil {
			return nil, errors.New("witness vkey for " + w.Name + ": " + err.Error())
		}
		p.Witnesses = append(p.Witnesses, WitnessPolicy{
			Name:      w.Name,
			Operator:  w.Operator,
			PublicKey: pk,
		})
	}
	return p, nil
}
