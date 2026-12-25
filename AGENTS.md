# ZeroTrust — cliente verificador D2/C2SP

Módulo Go independiente de NexusZT que verifica offline notas de checkpoint D2/C2SP. Solo stdlib de Go, sin dependencias externas.

## Comandos (raíz del repo)

- `go build ./...` — compila todo
- `go vet ./...` — análisis estático
- `go test ./...` — todos los tests (paquete `internal/d2note`, `testing` estándar + `t.TempDir` para bundles)
- `go run ./cmd/verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>]` — verifica un bundle

## CLI

`verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>]`

Lee del bundle:
- `checkpoint.json` — campos `root` (64 hex minúsculas), `tree_size`, `leaf_index`
- `root.bin` — exactamente 32 bytes
- `checkpoint.note` — cuerpo canónico + líneas de firma (prefijo em-dash U+2014)

`[witness-keys-dir]` lee solo archivos `.hex` (nombre de archivo = witness_id, contenido = clave pública hex de 64 chars). Los no-`.hex` o inválidos se ignoran.

`--policy <file>` carga anclas de confianza JSON: `logs` (origin, `key_id` 4 bytes hex, `public_key` hex/base64) y `witnesses` (name, operator, `vkey` hex/base64). Ver `internal/d2note/note.go`, type `policyJSON`.

Salida de error en stderr con prefijo `FAIL:`. Códigos de salida:
- `0` = OK
- `1` = fallo
- `2` = legacy (origen `nexus-zt.tlog/v1/`)

## Estructura

- `cmd/verify-d2/main.go` — punto de entrada CLI (package `main`)
- `internal/d2note/` — librería (package `d2note`)
  - `note.go` — parseo de nota D2, cuerpo canónico, firmas, CRLF→LF, `CargarPolicy`
  - `crypto.go` — `DerivarKeyID`, `DecodificarPayload`, `VerificarEd25519`, `TipoDePayload`, `EmDash`, `ValidarWitnessID`, `ClavePublicaDesdeHex`
  - `verify.go` — quórum 2-of-3 (`VerificarQuorum`), `VerificarRootContraJSON`, `LeafIndexValido`
  - `note_test.go` — tests con `testing` estándar y `t.TempDir()` para bundles

## Convenciones

- Módulo: `github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp`, Go 1.27.
- Sin dependencias externas: solo stdlib de Go.
- CRLF→LF se normaliza en `checkpoint.note` y en archivos de claves `.hex`.
- Quórum: al menos 2 cosignaturas verificadas con testigos/operadores distintos (2-of-3).
- `.atl/` es infraestructura de OpenCode (skill registry), no parte del proyecto.
- Especificación: `docs/especificacion-cliente-verificador-go-d2-c2sp.md`.
- Tareas ODD: `odd/tasks/cliente-verificador-go-d2-c2sp.md`.
- No hay CI ni pre-commit configurados. README.md tiene instrucciones de uso.
