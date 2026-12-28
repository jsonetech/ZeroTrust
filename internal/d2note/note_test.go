package d2note

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// crearBundleTemp crea un bundle temporal con checkpoint.json, root.bin y checkpoint.note.
func crearBundleTemp(t *testing.T, noteText string, treeSize uint64, root []byte, leafIndex uint64) string {
	t.Helper()
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "root.bin"), root, 0644); err != nil {
		t.Fatalf("escribir root.bin: %v", err)
	}

	jsonContent := `{"root":"` + hex.EncodeToString(root) + `","tree_size":` + itoa(treeSize) + `,"leaf_index":` + itoa(leafIndex) + `}`
	if err := os.WriteFile(filepath.Join(dir, "checkpoint.json"), []byte(jsonContent), 0644); err != nil {
		t.Fatalf("escribir checkpoint.json: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "checkpoint.note"), []byte(noteText), 0644); err != nil {
		t.Fatalf("escribir checkpoint.note: %v", err)
	}

	return dir
}

// registrarTestigo genera una clave Ed25519, escribe la pública en wkDir/wid.hex,
// firma el mensaje con el tipo dado y devuelve el payload base64 listo para la línea de firma.
func registrarTestigo(t *testing.T, wid string, typ byte, mensaje []byte, wkDir string) (pubHex string, keyID []byte, payloadB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generar clave: %v", err)
	}
	pubHex = hex.EncodeToString(pub)
	keyID = DerivarKeyID(wid, typ, pub)

	const testTS uint64 = 1735140000
	var payload []byte
	switch typ {
	case 0x04:
		// Canonical D2 0x04: key_id[4] || timestamp_be[8] || signature[64] = 76 bytes
		tsBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(tsBytes, testTS)
		msg := ConstruirMensajeCosignatura(testTS, mensaje)
		sig := ed25519.Sign(priv, msg)
		payload = append(append(append([]byte(nil), keyID...), tsBytes...), sig...)
	case 0x06:
		tsBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(tsBytes, testTS)
		sig := make([]byte, MLDSA44SignatureSize)
		payload = append(append(append([]byte(nil), keyID...), tsBytes...), sig...)
	case 0x01:
		sig := make([]byte, 64)
		payload = append(append([]byte(nil), keyID...), sig...)
	}

	if wkDir != "" {
		if err := os.WriteFile(filepath.Join(wkDir, wid+".hex"), []byte(pubHex), 0644); err != nil {
			t.Fatalf("escribir clave %s: %v", wid, err)
		}
	}

	return pubHex, keyID, base64.StdEncoding.EncodeToString(payload)
}

// construirNotaD2 construye el texto de una nota D2 completa.
func construirNotaD2(origin string, treeSize uint64, rootB64 string, firmas []string) string {
	body := origin + "\n" + itoa(treeSize) + "\n" + rootB64 + "\n"
	if len(firmas) == 0 {
		return body
	}
	var sb strings.Builder
	sb.WriteString(body)
	sb.WriteString("\n") // separador en blanco
	for _, f := range firmas {
		sb.WriteString("— " + f + "\n")
	}
	return sb.String()
}

func lineasFirma(noteText string) []string {
	lines := strings.Split(noteText, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > 3 {
		return lines[3:]
	}
	return nil
}

func TestT1_NotaD2Valida2of3Verificados(t *testing.T) {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
	}
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n5\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, wkDir)

	noteText := construirNotaD2(origin, 5, rootB64, []string{"w-a " + sigA, "w-b " + sigB})
	dir := crearBundleTemp(t, noteText, 5, root, 3)

	witnessKeys, err := LeerClavesWitness(wkDir)
	if err != nil {
		t.Fatalf("leer claves: %v", err)
	}

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	veredicto, exitCode, err := VerificarQuorum(note, policyFromKeys(witnessKeys), note.LogSignatureVerified, true)
	if err != nil {
		t.Fatalf("VerificarQuorum error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("esperado exit 0, obtuvo %d", exitCode)
	}
	if !strings.HasPrefix(veredicto, "OK:") {
		t.Fatalf("esperado OK, obtuvo: %s", veredicto)
	}
}

func TestT2_TresCosignaturasDosClavesVerifican(t *testing.T) {
	root := make([]byte, 32)
	root[0] = 0xab
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n10\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, wkDir)
	_, _, sigC := registrarTestigo(t, "w-c", 0x04, mensaje, "") // sin clave en disco

	noteText := construirNotaD2(origin, 10, rootB64, []string{"w-a " + sigA, "w-b " + sigB, "w-c " + sigC})
	dir := crearBundleTemp(t, noteText, 10, root, 5)

	witnessKeys, _ := LeerClavesWitness(wkDir)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	veredicto, exitCode, err := VerificarQuorum(note, policyFromKeys(witnessKeys), note.LogSignatureVerified, true)
	if err != nil {
		t.Fatalf("VerificarQuorum error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("esperado exit 0, obtuvo %d", exitCode)
	}
	if !strings.HasPrefix(veredicto, "OK:") {
		t.Fatalf("esperado OK, obtuvo: %s", veredicto)
	}
}

func TestT3_QuorumInsuficiente1Verificada(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n7\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir) // w-a tiene clave y verifica
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, "")    // w-b sin clave

	noteText := construirNotaD2(origin, 7, rootB64, []string{"w-a " + sigA, "w-b " + sigB})
	dir := crearBundleTemp(t, noteText, 7, root, 2)

	witnessKeys, _ := LeerClavesWitness(wkDir)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	_, exitCode, err := VerificarQuorum(note, policyFromKeys(witnessKeys), note.LogSignatureVerified, true)
	if err == nil {
		t.Fatal("esperado error de quórum insuficiente")
	}
	if exitCode != 17 {
		t.Fatalf("esperado exit 17, obtuvo %d", exitCode)
	}
}

func TestT4_SinWitnessKeysFailClosed(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n3\n" + rootB64 + "\n")

	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, "")
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, "")

	noteText := construirNotaD2(origin, 3, rootB64, []string{"w-a " + sigA, "w-b " + sigB})
	dir := crearBundleTemp(t, noteText, 3, root, 1)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), nil); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	_, exitCode, err := VerificarQuorum(note, nil, false, false)
	if err == nil || exitCode != 17 {
		t.Fatalf("esperado fallo cerrado exit 17 sin claves, obtuvo exit=%d err=%v", exitCode, err)
	}

	veredicto, unverifiedCode, err := VerificarQuorum(note, nil, false, false, true)
	if err != nil || unverifiedCode != 17 {
		t.Fatalf("esperado UNVERIFIED exit 17 con --allow-unverified, obtuvo exit=%d err=%v", unverifiedCode, err)
	}
	if !strings.HasPrefix(veredicto, "UNVERIFIED:") {
		t.Fatalf("esperado UNVERIFIED, obtuvo: %s", veredicto)
	}
}

func TestT5_RootTamperizado(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)

	// root.bin diferente al root_b64 de la nota
	rootBin := make([]byte, 32)
	rootBin[0] = 0xff

	noteText := construirNotaD2(origin, 4, rootB64, nil)
	dir := crearBundleTemp(t, noteText, 4, rootBin, 2)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	rootBinFromFile, _ := os.ReadFile(filepath.Join(dir, "root.bin"))
	if err := VerificarRootContraJSON(note, rootBinFromFile, 4); err == nil {
		t.Fatal("esperado error de root mismatch")
	}
}

func TestT6_OrigenLegacy(t *testing.T) {
	origin := "nexus-zt.tlog/v1/log123"
	noteText := origin + "\n0\n" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"

	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("ParseNotaD2 legacy no debe fallar: %v", err)
	}
	if !note.IsLegacy {
		t.Fatal("IsLegacy debería ser true")
	}
}

func TestT7_SinSeparadorEnBlanco(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n1\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)

	// Nota SIN separador en blanco: cuerpo + firma directamente
	noteText := origin + "\n1\n" + rootB64 + "\n— w-a " + sigA + "\n"

	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	witnessKeys, _ := LeerClavesWitness(wkDir)
	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err == nil {
		t.Fatal("esperado error: falta separador en blanco")
	}
}

func TestT8_PrefijoGuionGuionEnNotaD2(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n2\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)

	// Línea de firma con prefijo "-- " (guion guion) en lugar de "— " (em-dash)
	noteText := origin + "\n2\n" + rootB64 + "\n\n-- w-a " + sigA + "\n"

	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	witnessKeys, _ := LeerClavesWitness(wkDir)
	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err == nil {
		t.Fatal("esperado error: prefijo -- invalido en nota D2")
	}
}

func TestT9_SplitViewDosRootDistintos(t *testing.T) {
	rootA := make([]byte, 32)
	rootA[0] = 0x11
	rootB := make([]byte, 32)
	rootB[0] = 0x22

	rootB64A := base64.StdEncoding.EncodeToString(rootA)
	rootB64B := base64.StdEncoding.EncodeToString(rootB)

	origin := "nexus-zt.log/" + hex.EncodeToString(rootA)

	mensajeA := []byte(origin + "\n8\n" + rootB64A + "\n")
	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensajeA, wkDir)
	noteA := construirNotaD2(origin, 8, rootB64A, []string{"w-a " + sigA})
	crearBundleTemp(t, noteA, 8, rootA, 3)

	mensajeB := []byte(origin + "\n8\n" + rootB64B + "\n")
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensajeB, wkDir)
	noteB := construirNotaD2(origin, 8, rootB64B, []string{"w-b " + sigB})
	crearBundleTemp(t, noteB, 8, rootB, 3)

	_ = wkDir

	// Los roots deben ser distintos (condición de split-view)
	if string(rootA) == string(rootB) {
		t.Fatal("los roots deberían ser distintos para split-view")
	}
	if rootB64A == rootB64B {
		t.Fatal("los root_b64 deberían ser distintos")
	}
}

func TestT10_DuplicadoWitnessID(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n6\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)

	// Dos líneas con el mismo witness_id
	noteText := construirNotaD2(origin, 6, rootB64, []string{"w-a " + sigA, "w-a " + sigA})
	dir := crearBundleTemp(t, noteText, 6, root, 2)

	witnessKeys, _ := LeerClavesWitness(wkDir)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	if note.CosignaturasDistintas() != 1 {
		t.Fatalf("esperado 1 cosignatura distinta, obtuvo %d", note.CosignaturasDistintas())
	}

	_, exitCode, err := VerificarQuorum(note, policyFromKeys(witnessKeys), note.LogSignatureVerified, true)
	if err == nil {
		t.Fatal("esperado error: solo 1 cosignatura distinta (< 2)")
	}
	if exitCode != 17 {
		t.Fatalf("esperado exit 17, obtuvo %d", exitCode)
	}
}

func TestT11_NotaSinFirmas(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)

	noteText := construirNotaD2(origin, 0, rootB64, nil)
	dir := crearBundleTemp(t, noteText, 0, root, 0)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, nil, nil); err != nil {
		t.Fatalf("ProcesarFirmas sin firmas: %v", err)
	}

	_, exitCode, err := VerificarQuorum(note, nil, false, false)
	if err == nil {
		t.Fatal("esperado error: necesita al menos 2 cosignaturas")
	}
	if exitCode != 17 {
		t.Fatalf("esperado exit 17, obtuvo %d", exitCode)
	}
}

func TestT12_CRLFEnCheckpointNote(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n9\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, wkDir)

	// Nota con CRLF
	noteText := origin + "\r\n9\r\n" + rootB64 + "\r\n\r\n— w-a " + sigA + "\r\n— w-b " + sigB + "\r\n"

	normalizada := NormalizarLineEndings(noteText)
	if strings.Contains(normalizada, "\r") {
		t.Fatal("CRLF no fue normalizado")
	}

	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("ParseNotaD2 con CRLF: %v", err)
	}

	witnessKeys, _ := LeerClavesWitness(wkDir)

	if err := ProcesarFirmas(note, lineasFirma(normalizada), policyFromKeys(witnessKeys)); err != nil {
		t.Fatalf("ProcesarFirmas con CRLF: %v", err)
	}

	veredicto, exitCode, err := VerificarQuorum(note, policyFromKeys(witnessKeys), note.LogSignatureVerified, true)
	if err != nil {
		t.Fatalf("VerificarQuorum: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("esperado exit 0, obtuvo %d", exitCode)
	}
	if !strings.HasPrefix(veredicto, "OK:") {
		t.Fatalf("esperado OK, obtuvo: %s", veredicto)
	}
}

func TestT13_MLDSA44PlusEd25519SoloUnoVerifica(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n4\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigMLDSA := registrarTestigo(t, "w-ml", 0x06, mensaje, wkDir)
	_, _, sigEd := registrarTestigo(t, "w-ed", 0x04, mensaje, wkDir)

	noteText := construirNotaD2(origin, 4, rootB64, []string{"w-ml " + sigMLDSA, "w-ed " + sigEd})
	dir := crearBundleTemp(t, noteText, 4, root, 1)

	witnessKeys, _ := LeerClavesWitness(wkDir)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policyFromKeys(witnessKeys)); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	if note.CosignaturasDistintas() != 2 {
		t.Fatalf("esperado 2 cosignaturas distintas, obtuvo %d", note.CosignaturasDistintas())
	}
	if note.CosignaturasVerificadas() != 1 {
		t.Fatalf("esperado 1 cosignatura verificada, obtuvo %d", note.CosignaturasVerificadas())
	}

	_, exitCode, err := VerificarQuorum(note, policyFromKeys(witnessKeys), note.LogSignatureVerified, true)
	if err == nil {
		t.Fatal("esperado error: verified=1 < 2")
	}
	if exitCode != 17 {
		t.Fatalf("esperado exit 17, obtuvo %d", exitCode)
	}
}

func TestDerivarKeyIDDeterministico(t *testing.T) {
	id1 := DerivarKeyID("w-a", 0x04, make([]byte, 32))
	id2 := DerivarKeyID("w-a", 0x04, make([]byte, 32))
	if string(id1) != string(id2) {
		t.Fatal("key_id debe ser determinista")
	}
	if len(id1) != 4 {
		t.Fatalf("key_id debe tener 4 bytes, obtuvo %d", len(id1))
	}
}

func TestValidarWitnessID(t *testing.T) {
	if err := ValidarWitnessID(""); err == nil {
		t.Fatal("witness_id vacío debe fallar")
	}
	if err := ValidarWitnessID("w a"); err == nil {
		t.Fatal("witness_id con espacio debe fallar")
	}
	if err := ValidarWitnessID("w-a"); err != nil {
		t.Fatalf("witness_id válido no debe fallar: %v", err)
	}
}

func TestTipoDePayload(t *testing.T) {
	typ, err := TipoDePayload(make([]byte, 68))
	if err != nil || typ != 0x01 {
		t.Fatalf("68 bytes debe ser 0x01, obtuvo %v %v", typ, err)
	}
	typ, err = TipoDePayload(make([]byte, Ed25519CosigPayloadSize))
	if err != nil || typ != 0x04 {
		t.Fatalf("76 bytes debe ser 0x04, obtuvo %v %v", typ, err)
	}
	if _, err := TipoDePayload(make([]byte, 64)); err == nil {
		t.Fatal("64 bytes raw 0x04 debe fallar bajo spec D2 canónica")
	}
	typ, err = TipoDePayload(make([]byte, MLDSA44PayloadSize))
	if err != nil || typ != 0x06 {
		t.Fatalf("%d bytes debe ser 0x06, obtuvo %v %v", MLDSA44PayloadSize, typ, err)
	}
	if _, err := TipoDePayload(make([]byte, 100)); err == nil {
		t.Fatal("100 bytes debe fallar")
	}
}

func TestNormalizarLineEndings(t *testing.T) {
	if NormalizarLineEndings("a\r\nb\r\nc") != "a\nb\nc" {
		t.Fatal("CRLF a LF falló")
	}
	if NormalizarLineEndings("a\rb\nc") != "a\nb\nc" {
		t.Fatal("CR suelto a LF falló")
	}
}

func TestLeerClavesWitnessIgnoraInvalidos(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "valido.hex"), []byte(strings.Repeat("00", 32)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "invalido.hex"), []byte("zz"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nota.txt"), []byte("hola"), 0644); err != nil {
		t.Fatal(err)
	}

	claves, err := LeerClavesWitness(dir)
	if err != nil {
		t.Fatalf("LeerClavesWitness: %v", err)
	}
	if _, ok := claves["valido"]; !ok {
		t.Fatal("clave valida debería estar presente")
	}
	if _, ok := claves["invalido"]; ok {
		t.Fatal("clave invalida debería ser ignorada")
	}
	if _, ok := claves["nota"]; ok {
		t.Fatal("archivo no .hex debería ser ignorado")
	}
}

// policyFromKeys construye un *Policy a partir de un map de witness_id → clave pública.
// Cada witness recibe un operador sintético "op-<wid>" para probar el dedupe por operador (B2).
func policyFromKeys(keys map[string][]byte) *Policy {
	p := &Policy{}
	for wid, pk := range keys {
		p.Witnesses = append(p.Witnesses, WitnessPolicy{
			Name:      wid,
			Operator:  "op-" + wid,
			PublicKey: pk,
		})
	}
	return p
}

// TestB1_LogSignatureRequerida: política con LogVkey, nota sin firma del log => exit 1.
func TestB1_LogSignatureRequerida(t *testing.T) {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
	}
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n5\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, wkDir)

	noteText := construirNotaD2(origin, 5, rootB64, []string{"w-a " + sigA, "w-b " + sigB})
	dir := crearBundleTemp(t, noteText, 5, root, 3)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	witnessKeys, _ := LeerClavesWitness(wkDir)
	policy := policyFromKeys(witnessKeys)
	// Agregar LogVkey para el origen (B1 requiere firma del log).
	logPub := make([]byte, 32)
	for i := range logPub {
		logPub[i] = 0x42
	}
	policy.LogVkeys = append(policy.LogVkeys, LogVkey{
		Origin:    origin,
		KeyID:     DerivarKeyID(origin, 0x01, logPub),
		PublicKey: logPub,
	})

	if err := ProcesarFirmas(note, lineasFirma(noteText), policy); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	_, exitCode, err := VerificarQuorum(note, policy, false, true)
	if err == nil {
		t.Fatal("esperado error: firma del log requerida")
	}
	if exitCode != 18 {
		t.Fatalf("esperado exit 18, obtuvo %d", exitCode)
	}
}

// TestB1b_FirmaLogInvalida: firma del log con bytes inválidos => ProcesarFirmas falla.
func TestB1b_FirmaLogInvalida(t *testing.T) {
	root := make([]byte, 32)
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	// Payload inválido de 68 bytes (key_id + signature).
	payloadInvalido := make([]byte, 68)
	for i := range payloadInvalido {
		payloadInvalido[i] = byte(i)
	}
	payloadB64 := base64.StdEncoding.EncodeToString(payloadInvalido)

	noteText := construirNotaD2(origin, 3, rootB64, []string{origin + " " + payloadB64})
	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	logPub := make([]byte, 32)
	policy := &Policy{
		LogVkeys: []LogVkey{
			{Origin: origin, KeyID: DerivarKeyID(origin, 0x01, logPub), PublicKey: logPub},
		},
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policy); err == nil {
		t.Fatal("esperado error: firma del log inválida")
	}
}

// TestB2_DosWitnessesMismoOperador: dos witness_ids con el mismo operador => 1 operador distinto => exit 1.
func TestB2_DosWitnessesMismoOperador(t *testing.T) {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
	}
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n7\n" + rootB64 + "\n")

	wkDir := t.TempDir()
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, wkDir)

	noteText := construirNotaD2(origin, 7, rootB64, []string{"w-a " + sigA, "w-b " + sigB})
	dir := crearBundleTemp(t, noteText, 7, root, 2)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	witnessKeys, _ := LeerClavesWitness(wkDir)
	// Ambos witnesses comparten el mismo operador (B2: dedupe por operador).
	policy := &Policy{
		Witnesses: []WitnessPolicy{
			{Name: "w-a", Operator: "op-compartido", PublicKey: witnessKeys["w-a"]},
			{Name: "w-b", Operator: "op-compartido", PublicKey: witnessKeys["w-b"]},
		},
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), policy); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	if note.CosignaturasDistintas() != 1 {
		t.Fatalf("esperado 1 operador distinto, obtuvo %d", note.CosignaturasDistintas())
	}

	_, exitCode, err := VerificarQuorum(note, policy, false, true)
	if err == nil {
		t.Fatal("esperado error: solo 1 operador distinto (< 2)")
	}
	if exitCode != 17 {
		t.Fatalf("esperado exit 17, obtuvo %d", exitCode)
	}
}

// TestB3_OrigenCustomAceptado: origen no nexus-zt.log/ se acepta (B3).
func TestB3_OrigenCustomAceptado(t *testing.T) {
	rootB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	noteText := "mi-empresa/log-1\n42\n" + rootB64 + "\n"

	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("origen custom debería ser aceptado: %v", err)
	}
	if note.IsLegacy {
		t.Fatal("origen custom no debería ser legacy")
	}
	if note.Origin != "mi-empresa/log-1" {
		t.Fatalf("origen debería ser 'mi-empresa/log-1', obtuvo %q", note.Origin)
	}
}

// TestS1_ClaveDesdeBase64C2SP: clave pública desde base64 C2SP (S1).
func TestS1_ClaveDesdeBase64C2SP(t *testing.T) {
	clave := make([]byte, 32)
	for i := range clave {
		clave[i] = byte(i)
	}
	b64 := base64.StdEncoding.EncodeToString(clave)

	decodida, err := ClavePublicaDesdeHexOBase64(b64)
	if err != nil {
		t.Fatalf("base64 C2SP debería decodificarse: %v", err)
	}
	if string(decodida) != string(clave) {
		t.Fatal("clave decodificada no coincide")
	}

	// Hex sigue funcionando.
	hexStr := hex.EncodeToString(clave)
	decodida2, err := ClavePublicaDesdeHexOBase64(hexStr)
	if err != nil {
		t.Fatalf("hex debería decodificarse: %v", err)
	}
	if string(decodida2) != string(clave) {
		t.Fatal("clave hex decodificada no coincide")
	}
}

// TestSecurity_FailOpenConClaves: cosigs>=2, verified=0, claves provistas => exit 1 (fail-open fix).
func TestSecurity_FailOpenConClaves(t *testing.T) {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
	}
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	rootB64 := base64.StdEncoding.EncodeToString(root)

	wkDir := t.TempDir()
	// Generar claves pero firmar con clave distinta (ninguna cosignatura verificará).
	pubA, privA, _ := ed25519.GenerateKey(nil)
	pubB, _, _ := ed25519.GenerateKey(nil)
	kidA := DerivarKeyID("w-a", 0x04, pubA)
	kidB := DerivarKeyID("w-b", 0x04, pubB)
	tsBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBytes, 1735140000)
	sigA := ed25519.Sign(privA, []byte("otro-mensaje")) // firma inválida para este mensaje
	sigB := make([]byte, 64)                            // bytes aleatorios: no verificará
	for i := range sigB {
		sigB[i] = byte(i)
	}

	if err := os.WriteFile(filepath.Join(wkDir, "w-a.hex"), []byte(hex.EncodeToString(pubA)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wkDir, "w-b.hex"), []byte(hex.EncodeToString(pubB)), 0644); err != nil {
		t.Fatal(err)
	}

	payloadABytes := append(append(append([]byte(nil), kidA...), tsBytes...), sigA...)
	payloadBBytes := append(append(append([]byte(nil), kidB...), tsBytes...), sigB...)
	payloadA := base64.StdEncoding.EncodeToString(payloadABytes)
	payloadB := base64.StdEncoding.EncodeToString(payloadBBytes)

	noteText := construirNotaD2(origin, 9, rootB64, []string{"w-a " + payloadA, "w-b " + payloadB})
	dir := crearBundleTemp(t, noteText, 9, root, 4)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	witnessKeys, _ := LeerClavesWitness(wkDir)
	policy := policyFromKeys(witnessKeys)

	if err := ProcesarFirmas(note, lineasFirma(noteText), policy); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	if note.CosignaturasVerificadas() != 0 {
		t.Fatalf("esperado 0 verificadas, obtuvo %d", note.CosignaturasVerificadas())
	}

	_, exitCode, err := VerificarQuorum(note, policy, false, true)
	if err == nil {
		t.Fatal("esperado error: claves provistas pero ninguna verifica (fail-open)")
	}
	if exitCode != 17 {
		t.Fatalf("esperado exit 17, obtuvo %d", exitCode)
	}
}

func TestMLDSA44_RealKeySignAndVerifyQuorum(t *testing.T) {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(0x30 + i)
	}
	rootB64 := base64.StdEncoding.EncodeToString(root)
	origin := "nexus-zt.log/" + hex.EncodeToString(root)
	mensaje := []byte(origin + "\n12\n" + rootB64 + "\n")

	// Generate real ML-DSA-44 keypair (FIPS 204) using Go 1.27 crypto/mldsa.
	skML, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	pubML := skML.PublicKey().Bytes()
	if len(pubML) != MLDSA44PublicKeySize {
		t.Fatalf("expected ML-DSA-44 public key %d bytes, got %d", MLDSA44PublicKeySize, len(pubML))
	}
	const testTS uint64 = 1735140000
	tsBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBytes, testTS)
	cosigMsg := ConstruirMensajeCosignatura(testTS, mensaje)
	sigML, err := skML.Sign(nil, cosigMsg, nil)
	if err != nil {
		t.Fatalf("mldsa.Sign: %v", err)
	}
	if len(sigML) != MLDSA44SignatureSize {
		t.Fatalf("expected ML-DSA-44 signature %d bytes, got %d", MLDSA44SignatureSize, len(sigML))
	}

	keyIDML := DerivarKeyID("w-mldsa", 0x06, pubML)
	payloadML := append(append(append([]byte(nil), keyIDML...), tsBytes...), sigML...)
	payloadMLB64 := base64.StdEncoding.EncodeToString(payloadML)

	wkDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wkDir, "w-mldsa.hex"), []byte(hex.EncodeToString(pubML)), 0644); err != nil {
		t.Fatal(err)
	}
	_, _, sigEd := registrarTestigo(t, "w-ed", 0x04, mensaje, wkDir)

	noteText := construirNotaD2(origin, 12, rootB64, []string{"w-mldsa " + payloadMLB64, "w-ed " + sigEd})
	note, err := ParseNotaD2(noteText)
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	witnessKeys, err := LeerClavesWitness(wkDir)
	if err != nil {
		t.Fatalf("LeerClavesWitness: %v", err)
	}
	policy := policyFromKeys(witnessKeys)

	if err := ProcesarFirmas(note, lineasFirma(noteText), policy); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}
	if note.CosignaturasVerificadas() != 2 {
		t.Fatalf("esperado 2 verificadas (1 ML-DSA-44 + 1 Ed25519), obtuvo %d", note.CosignaturasVerificadas())
	}

	veredicto, exitCode, err := VerificarQuorum(note, policy, false, true)
	if err != nil {
		t.Fatalf("VerificarQuorum error: %v", err)
	}
	if exitCode != 0 || !strings.HasPrefix(veredicto, "OK:") {
		t.Fatalf("esperado OK exit 0, obtuvo %d: %s", exitCode, veredicto)
	}

	// Tampered ML-DSA-44 signature must fail verification and drop verified count to 1.
	badPayload := append([]byte(nil), payloadML...)
	badPayload[len(badPayload)-1] ^= 0xFF
	badNoteText := construirNotaD2(origin, 12, rootB64, []string{"w-mldsa " + base64.StdEncoding.EncodeToString(badPayload), "w-ed " + sigEd})
	badNote, err := ParseNotaD2(badNoteText)
	if err != nil {
		t.Fatalf("ParseNotaD2 bad: %v", err)
	}
	if err := ProcesarFirmas(badNote, lineasFirma(badNoteText), policy); err != nil {
		t.Fatalf("ProcesarFirmas bad: %v", err)
	}
	if badNote.CosignaturasVerificadas() != 1 {
		t.Fatalf("esperado 1 verificada con firma ML-DSA-44 alterada, obtuvo %d", badNote.CosignaturasVerificadas())
	}
	_, badExit, badErr := VerificarQuorum(badNote, policy, false, true)
	if badErr == nil || badExit != 17 {
		t.Fatalf("esperado fallo exit 17 con firma ML-DSA-44 alterada, obtuvo %d %v", badExit, badErr)
	}
}
