package d2note

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// CheckpointNote representa una nota de checkpoint D2 parseada.
type CheckpointNote struct {
	Origin         string
	TreeSize       uint64
	Root           []byte // 32 bytes
	CanonicalText  []byte // <origin>\n<tree_size>\n<root_b64>\n
	LogSignature   *LogSignature
	Cosignatures   []Cosignature
	IsLegacy       bool
}

// LogSignature representa una firma de log (tipo 0x01).
type LogSignature struct {
	WitnessID string // debe ser igual a Origin
	KeyID     []byte // 4 bytes
	Signature []byte // 64 bytes
}

// Cosignature representa una cosignatura de testigo (tipo 0x04 o 0x06).
type Cosignature struct {
	WitnessID  string
	Type       byte // 0x04 Ed25519, 0x06 ML-DSA-44
	KeyID      []byte // 4 bytes (para 0x04 y 0x06)
	Timestamp  []byte // 8 bytes big-endian (solo 0x06)
	Signature  []byte // 64 bytes (0x04) o 102 bytes (0x06)
	Payload    []byte // payload completo decodado
	Verified   bool   // solo para 0x04
}

var (
	errTruncated    = errors.New("checkpoint.note is truncated")
	errNoSeparator  = errors.New("checkpoint.note requires a blank line before the signature lines")
	errNoCosigs        = func(n int) error { return errors.New("checkpoint.note needs at least 2 witness cosignatures, found " + itoa(uint64(n))) }
	errVerifiedQuorum  = func(n int) error { return errors.New("at least 2 witness cosignatures must verify with witness-keys, verified " + itoa(uint64(n))) }
	errRootMismatch = errors.New("checkpoint.note root differs from root.bin")
	errLegacy       = func(o string) error { return errors.New("legacy origin " + o + " is not witnessed (D2 not applicable)") }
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

	// Validar origin
	if strings.HasPrefix(origin, "nexus-zt.tlog/v1/") {
		note.IsLegacy = true
		note.Origin = origin
		return note, errLegacy(origin)
	}
	if !strings.HasPrefix(origin, "nexus-zt.log/") {
		return nil, errors.New("checkpoint.note has an invalid origin: '" + origin + "'")
	}
	hexPart := origin[len("nexus-zt.log/"):]
	if len(hexPart) != 64 {
		return nil, errors.New("checkpoint.note has an invalid origin: '" + origin + "'")
	}
	for _, c := range hexPart {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("checkpoint.note has an invalid origin: '" + origin + "'")
		}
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
// lines incluye la línea 4 (separador) y siguientes.
func ProcesarFirmas(note *CheckpointNote, lines []string, witnessKeys map[string][]byte) error {
	if len(lines) == 0 {
		return nil // Nota sin firmas: estructuralmente válida, sin quórum
	}

	// Línea 4 debe estar vacía (separador) si hay firmas.
	if strings.TrimSpace(lines[0]) != "" {
		return errNoSeparator
	}

	seenWitnesses := make(map[string]bool)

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
			keyID := DerivarKeyID(wid, 0x01, note.Root)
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

		case 0x04: // Ed25519 cosignature: payload puro de 64 bytes (sin key_id embebido)
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true

			var verified bool
			if witnessKeys != nil {
				if pubKey, ok := witnessKeys[wid]; ok {
					v, verr := VerificarEd25519(wid, payload, note.CanonicalText, pubKey)
					if verr != nil {
						return verr
					}
					verified = v
				}
			}

			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID: wid,
				Type:      0x04,
				KeyID:     nil, // 0x04 no lleva key_id en el payload
				Signature: payload[0:64],
				Payload:   payload,
				Verified:  verified,
			})

		case 0x06: // ML-DSA-44 cosignature
			if seenWitnesses[wid] {
				continue
			}
			seenWitnesses[wid] = true
			note.Cosignatures = append(note.Cosignatures, Cosignature{
				WitnessID:  wid,
				Type:       0x06,
				KeyID:      payload[0:4],
				Timestamp:  payload[4:12],
				Signature:  payload[12:114],
				Payload:    payload,
				Verified:   false,
			})
		}
	}

	return nil
}

// CosignaturasDistintas devuelve el número de witness_ids distintos entre las cosignaturas.
func (n *CheckpointNote) CosignaturasDistintas() int {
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

// CosignaturasVerificadas devuelve el número de cosignaturas Ed25519 verificadas con witness_ids distintos.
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
