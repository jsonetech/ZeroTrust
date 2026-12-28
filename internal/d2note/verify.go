package d2note

import (
	"bytes"
	"encoding/hex"
	"errors"
)

// Veredicto representa el resultado de la verificación.
type Veredicto struct {
	Mensaje  string
	ExitCode int
	Tipo     string // "OK", "UNVERIFIED", "FAIL"
}

// VerificarQuorum aplica las reglas de quórum 2-of-3 y devuelve el veredicto.
// policy puede ser nil (sin claves de confianza: fallo cerrado salvo --allow-unverified).
// logSignatureVerified indica si la firma del log se verificó correctamente (B1).
// keysProvided indica si se proporcionaron claves de testigo o una política con claves.
// allowUnverified, cuando es true y no hay claves, produce un estado UNVERIFIED explícito
// (sin WARNING y nunca OK/0); nunca relaja la verificación cuando sí hay claves.
func VerificarQuorum(note *CheckpointNote, policy *Policy, logSignatureVerified bool, keysProvided bool, allowUnverified ...bool) (veredicto string, exitCode int, err error) {
	strictUnverified := len(allowUnverified) > 0 && allowUnverified[0]
	cosigs := note.CosignaturasDistintas()
	verified := note.CosignaturasVerificadas()

	// B1: si la política declara una clave de log, la firma del log debe estar verificada.
	if policy != nil && policy.LogVkeyForOrigin(note.Origin) != nil && !logSignatureVerified {
		return "", 18, errors.New("log checkpoint signature required but not verified")
	}

	// Security fix (A3-1): fail-open cuando cosigs >= 2 && verified == 0 con claves proporcionadas.
	if cosigs >= 2 && verified == 0 && keysProvided {
		return "", 17, errors.New("at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)")
	}

	if cosigs >= 2 && verified >= 2 {
		rootHex := hex.EncodeToString(note.Root)
		return "OK: checkpoint.note binds tree_size " + itoa(note.TreeSize) + " and root " + rootHex + " (" + itoa(uint64(verified)) + " cosignatures verified offline)", 0, nil
	}

	if cosigs >= 2 && verified == 0 {
		if strictUnverified {
			return "UNVERIFIED: witness-keys absent: " + itoa(uint64(cosigs)) + " cosignatures present, none verified (--allow-unverified)", 17, nil
		}
		return "", 17, errors.New("trust keys required: at least 2 witness cosignatures must verify with witness-keys or --policy keys (witness-keys absent)")
	}

	if cosigs >= 2 && verified >= 1 && verified < 2 {
		return "", 17, errors.New("at least 2 witness cosignatures must verify with witness-keys, verified " + itoa(uint64(verified)))
	}

	if cosigs < 2 {
		if !keysProvided && strictUnverified {
			return "UNVERIFIED: witness-keys absent: " + itoa(uint64(cosigs)) + " cosignatures present, none verified (--allow-unverified)", 17, nil
		}
		if !keysProvided {
			return "", 17, errors.New("trust keys required: provide witness-keys or --policy keys to verify checkpoint.note")
		}
		return "", 17, errors.New("checkpoint.note needs at least 2 witness cosignatures, found " + itoa(uint64(cosigs)))
	}

	return "", 17, errors.New("checkpoint.note verification failed")
}

// VerificarRootContraJSON comprueba que el root de la nota coincida con root.bin y que tree_size coincida con checkpoint.json.
func VerificarRootContraJSON(note *CheckpointNote, rootBin []byte, treeSizeJSON uint64) error {
	if !bytes.Equal(note.Root, rootBin) {
		return errRootMismatch
	}
	if note.TreeSize != treeSizeJSON {
		return errors.New("checkpoint.note tree_size " + itoa(note.TreeSize) + " differs from checkpoint.json " + itoa(treeSizeJSON))
	}
	return nil
}

// LeafIndexValido comprueba que leaf_index < tree_size.
func LeafIndexValido(leafIndex, treeSize uint64) error {
	if leafIndex >= treeSize {
		return errors.New("checkpoint.json leaf_index " + itoa(leafIndex) + " must be less than tree_size " + itoa(treeSize))
	}
	return nil
}

// VerificarTamperingRoot devuelve error si el root de la nota no coincide con root.bin.
func VerificarTamperingRoot(noteRoot []byte, rootBin []byte) error {
	if !bytes.Equal(noteRoot, rootBin) {
		return errors.New("checkpoint.note root differs from root.bin")
	}
	return nil
}
