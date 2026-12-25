package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp/internal/d2note"
)

type CheckpointJSON struct {
	Root      string `json:"root"`
	TreeSize  uint64 `json:"tree_size"`
	LeafIndex uint64 `json:"leaf_index"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "FAIL: usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>]")
		os.Exit(1)
	}
	bundleDir := os.Args[1]
	var witnessKeysDir string
	var policyFile string
	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		if args[i] == "--policy" && i+1 < len(args) {
			policyFile = args[i+1]
			i++
		} else if witnessKeysDir == "" && !strings.HasPrefix(args[i], "-") {
			witnessKeysDir = args[i]
		}
	}

	var policy *d2note.Policy
	if policyFile != "" {
		var err error
		policy, err = d2note.CargarPolicy(policyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "FAIL: policy not readable: "+err.Error())
			os.Exit(1)
		}
	}

	exitCode := run(bundleDir, witnessKeysDir, policy)
	os.Exit(exitCode)
}

func run(bundleDir, witnessKeysDir string, policy *d2note.Policy) int {
	// Leer checkpoint.json
	cpJSON, err := leerCheckpointJSON(bundleDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		return 1
	}

	// Leer root.bin
	rootBin, err := os.ReadFile(filepathJoin(bundleDir, "root.bin"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: root.bin not readable: "+err.Error())
		return 1
	}
	if len(rootBin) != 32 {
		fmt.Fprintln(os.Stderr, "FAIL: root.bin must be exactly 32 bytes")
		return 1
	}

	// Leer checkpoint.note (opcional)
	notePath := filepathJoin(bundleDir, "checkpoint.note")
	noteText, err := os.ReadFile(notePath)
	if err != nil {
		// Si no existe checkpoint.note, es un fallo (se necesita al menos el cuerpo canónico)
		fmt.Fprintln(os.Stderr, "FAIL: checkpoint.note not readable: "+err.Error())
		return 1
	}

	// Parsear la nota D2
	note, err := d2note.ParseNotaD2(string(noteText))
	if err != nil {
		if note != nil && note.IsLegacy {
			fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
			return 2
		}
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		return 1
	}

	// Validar cuerpo canónico contra checkpoint.json y root.bin
	if err := d2note.VerificarRootContraJSON(note, rootBin, cpJSON.TreeSize); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		return 1
	}

	// Validar leaf_index < tree_size
	if err := d2note.LeafIndexValido(cpJSON.LeafIndex, cpJSON.TreeSize); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		return 1
	}

	// Leer claves de testigo (opcional, solo para compatibilidad sin política).
	var keysProvided bool
	if witnessKeysDir != "" {
		_, err = d2note.LeerClavesWitness(witnessKeysDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "FAIL: witness-keys/ not readable: "+err.Error())
			return 1
		}
		keysProvided = true
	}
	if policy != nil {
		keysProvided = true
	}

	// Procesar firmas
	lines := strings.Split(string(noteText), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	// Las líneas de firma comienzan en la línea 4 (índice 3)
	var sigLines []string
	if len(lines) > 3 {
		sigLines = lines[3:]
	}

	if err := d2note.ProcesarFirmas(note, sigLines, policy); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		return 1
	}

	// Veredicto final
	veredicto, exitCode, err := d2note.VerificarQuorum(note, policy, note.LogSignatureVerified, keysProvided)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: "+err.Error())
		return exitCode
	}
	fmt.Println(veredicto)
	return exitCode
}

func filepathJoin(a, b string) string {
	return a + string(os.PathSeparator) + b
}

func leerCheckpointJSON(dir string) (*CheckpointJSON, error) {
	data, err := os.ReadFile(filepathJoin(dir, "checkpoint.json"))
	if err != nil {
		return nil, err
	}
	var cp CheckpointJSON
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, err
	}
	// Validar root: 64 hex minúsculos
	if len(cp.Root) != 64 {
		return nil, errors.New("checkpoint.json root must be 64 hex characters")
	}
	for _, c := range cp.Root {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("checkpoint.json root must be lowercase hex")
		}
	}
	return &cp, nil
}
