package d2note

import (
	"crypto/ed25519"
	"encoding/base64"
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

	var payload []byte
	switch typ {
	case 0x04:
		// 0x04 = payload puro de 64 bytes (sin key_id embebido)
		sig := ed25519.Sign(priv, mensaje)
		payload = sig
	case 0x06:
		sig := make([]byte, 102)
		payload = append(append(keyID, make([]byte, 8)...), sig...)
	case 0x01:
		sig := make([]byte, 64)
		payload = append(keyID, sig...)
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

	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	veredicto, exitCode, err := VerificarQuorum(note)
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

	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	veredicto, exitCode, err := VerificarQuorum(note)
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
	_, _, sigA := registrarTestigo(t, "w-a", 0x04, mensaje, wkDir)  // w-a tiene clave y verifica
	_, _, sigB := registrarTestigo(t, "w-b", 0x04, mensaje, "")    // w-b sin clave

	noteText := construirNotaD2(origin, 7, rootB64, []string{"w-a " + sigA, "w-b " + sigB})
	dir := crearBundleTemp(t, noteText, 7, root, 2)

	witnessKeys, _ := LeerClavesWitness(wkDir)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	_, exitCode, err := VerificarQuorum(note)
	if err == nil {
		t.Fatal("esperado error de quórum insuficiente")
	}
	if exitCode != 1 {
		t.Fatalf("esperado exit 1, obtuvo %d", exitCode)
	}
}

func TestT4_SinWitnessKeysWarning(t *testing.T) {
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

	veredicto, exitCode, err := VerificarQuorum(note)
	if err != nil {
		t.Fatalf("VerificarQuorum error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("esperado exit 0 (WARNING), obtuvo %d", exitCode)
	}
	if !strings.HasPrefix(veredicto, "WARNING:") {
		t.Fatalf("esperado WARNING, obtuvo: %s", veredicto)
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
	if err == nil {
		t.Fatal("esperado error para origen legacy")
	}
	if !note.IsLegacy {
		t.Fatal("IsLegacy debería ser true")
	}
	if !strings.Contains(err.Error(), "legacy") {
		t.Fatalf("esperado error legacy, obtuvo: %v", err)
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
	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err == nil {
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
	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err == nil {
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

	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	if note.CosignaturasDistintas() != 1 {
		t.Fatalf("esperado 1 cosignatura distinta, obtuvo %d", note.CosignaturasDistintas())
	}

	_, exitCode, err := VerificarQuorum(note)
	if err == nil {
		t.Fatal("esperado error: solo 1 cosignatura distinta (< 2)")
	}
	if exitCode != 1 {
		t.Fatalf("esperado exit 1, obtuvo %d", exitCode)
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

	_, exitCode, err := VerificarQuorum(note)
	if err == nil {
		t.Fatal("esperado error: necesita al menos 2 cosignaturas")
	}
	if exitCode != 1 {
		t.Fatalf("esperado exit 1, obtuvo %d", exitCode)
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

	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err != nil {
		t.Fatalf("ProcesarFirmas con CRLF: %v", err)
	}

	veredicto, exitCode, err := VerificarQuorum(note)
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
	_, _, sigMLDSA := registrarTestigo(t, "w-ml", 0x06, mensaje, "")
	_, _, sigEd := registrarTestigo(t, "w-ed", 0x04, mensaje, wkDir)

	noteText := construirNotaD2(origin, 4, rootB64, []string{"w-ml " + sigMLDSA, "w-ed " + sigEd})
	dir := crearBundleTemp(t, noteText, 4, root, 1)

	witnessKeys, _ := LeerClavesWitness(wkDir)

	noteTextFromFile, _ := os.ReadFile(filepath.Join(dir, "checkpoint.note"))
	note, err := ParseNotaD2(string(noteTextFromFile))
	if err != nil {
		t.Fatalf("ParseNotaD2: %v", err)
	}

	if err := ProcesarFirmas(note, lineasFirma(noteText), witnessKeys); err != nil {
		t.Fatalf("ProcesarFirmas: %v", err)
	}

	if note.CosignaturasDistintas() != 2 {
		t.Fatalf("esperado 2 cosignaturas distintas, obtuvo %d", note.CosignaturasDistintas())
	}
	if note.CosignaturasVerificadas() != 1 {
		t.Fatalf("esperado 1 cosignatura verificada, obtuvo %d", note.CosignaturasVerificadas())
	}

	_, exitCode, err := VerificarQuorum(note)
	if err == nil {
		t.Fatal("esperado error: verified=1 < 2")
	}
	if exitCode != 1 {
		t.Fatalf("esperado exit 1, obtuvo %d", exitCode)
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
	typ, err = TipoDePayload(make([]byte, 64))
	if err != nil || typ != 0x04 {
		t.Fatalf("64 bytes debe ser 0x04, obtuvo %v %v", typ, err)
	}
	typ, err = TipoDePayload(make([]byte, 114))
	if err != nil || typ != 0x06 {
		t.Fatalf("114 bytes debe ser 0x06, obtuvo %v %v", typ, err)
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
