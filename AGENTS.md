# ZeroTrust — cliente verificador D2/C2SP

Módulo Go independiente de NexusZT que verifica offline notas de checkpoint D2/C2SP.

## Comandos (raíz del repo)

- `go build ./...` — compila todo
- `go vet ./...` — análisis estático
- `go test ./...` — todos los tests (paquete `internal/d2note`)
- `go test ./internal/d2note/... -run TestNombre` — un test específico

## CLI

`go run ./cmd/verify-d2 <bundle-dir> [witness-keys-dir]`

Lee `checkpoint.json`, `root.bin` y `checkpoint.note` del bundle. Salidas de error en stderr con prefijo `FAIL:`.
Códigos de salida: 0 = OK, 1 = fallo, 2 = legacy (`nexus-zt.tlog/v1`).

## Estructura

- `cmd/verify-d2/main.go` — punto de entrada CLI (package `main`)
- `internal/d2note/` — librería de parsing y verificación (package `d2note`)
  - `note.go` — parseo de nota D2, cuerpo canónico, firmas, CRLF→LF
  - `crypto.go` — `DerivarKeyID`, `VerificarEd25519`, `TipoDePayload`, etc.
  - `verify.go` — quórum 2-of-3, `VerificarRootContraJSON`, `LeafIndexValido`
  - `note_test.go` — tests con `testing` estándar y `t.TempDir()` para bundles

## Convenciones

- Sin dependencias externas: solo stdlib de Go.
- Módulo: `github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp`, Go 1.27.
- README.md está vacío; no hay CI ni pre-commit configurados.
- `.atl/` es infraestructura de OpenCode (skill registry), no parte del proyecto.
- Especificación: `docs/especificacion-cliente-verificador-go-d2-c2sp.md`.
- Tareas ODD: `odd/tasks/cliente-verificador-go-d2-c2sp.md`.
