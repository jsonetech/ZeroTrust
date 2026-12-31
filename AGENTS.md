# ZeroTrust — Verificadores Offline D2/C2SP

Repositorio independiente de NexusZT que implementa verificadores offline de notas de checkpoint D2/C2SP en **Go, TypeScript, Python, C#, Java, C y Swift**, con soporte real de **Ed25519** y **ML-DSA-44 (FIPS 204)**.

## Comandos principales

- **Go (Windows):** `go build ./... && go vet ./... && go test -v ./...`
- **TypeScript (Windows, Node 26.15.1):** `cd typescript && npm run build && npm test`
- **Python (Windows, Python 3.15):** `cd python && python -m pytest -v`
- **C# (Windows, .NET 11):** `cd csharp && dotnet test D2Note.Verify.Tests.csproj`
- **Java (Kali WSL2, OpenJDK 21):** `cd java && mvn test -B`
- **C (Kali WSL2, CMake + Ninja + liboqs 0.12.0):** `cmake -S c -B /tmp/d2note-c-build -GNinja && cmake --build /tmp/d2note-c-build && ctest --test-dir /tmp/d2note-c-build --output-on-failure`
- **Swift (Kali WSL2, Swift 6.4.4 + liboqs 0.12.0):** `cd swift && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig /opt/swift-6.4.4/usr/bin/swift test --scratch-path /tmp/d2note-swift-build-644`

> Nota: `tools/verify-all-clients.py` existe y se ejecuta en CI (`.github/workflows/ci.yml`, job `cross-client-matrix`), pasando `--allow-unverified` cuando el caso del manifiesto lo declara. Soporta los presets `windows`, `wsl`, `all` y `--clients <lista>`.

## Contrato CLI unificado

`verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--allow-unverified] [--json]`  
`verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--allow-unverified] [--json]`

`verify-evidence-pack --manifest <file> [--policy <file> | --trust-keys <dir>] [--allow-unverified] [--json]`

Lee del bundle:
- `checkpoint.json` — campos `root` (64 hex minúsculas), `tree_size`, `leaf_index`
- `root.bin` — exactamente 32 bytes
- `checkpoint.note` — cuerpo canónico + líneas de firma (prefijo em-dash U+2014)

`[witness-keys-dir]` lee solo archivos `.hex` (nombre de archivo = witness_id, contenido = clave pública hex de 64 chars). Los no-`.hex` o inválidos se ignoran.

`--policy <file>` carga anclas de confianza JSON: `logs` (origin, `key_id` 4 bytes hex, `public_key` hex/base64), `witnesses` (name, operator, `vkey` hex/base64) y `receipt_keys` (hex/base64). Ver `internal/d2note/note.go`, type `policyJSON`.

Salida de error en stderr con prefijo `FAIL:`. Códigos de salida:
- `0` = `OK` (verificado exitosamente)
- `2` = error de argumentos CLI
- `3` = error de lectura de archivo/directorio
- `4` = error de formato (`checkpoint.note`, `checkpoint.json`, `root.bin`, base64 no canónico)
- `10` = error criptográfico o de integridad (`log signature invalid`, `root differs`, sello de retención inválido)
- `17` = quórum insuficiente, mismo operador, fail-open con claves provistas, o sin claves de confianza (legacy `nexus-zt.tlog/v1/` también cae aquí)
- `18` = política incumplida (`LogVkey` declarado pero falta firma de log; `retentionSeal` no confiable por política)

Estado `UNVERIFIED`: cuando no hay claves de confianza y se pasa `--allow-unverified`, el resultado es `UNVERIFIED` con salida ≠ 0 (nunca `OK`/0 sin claves de confianza).

## Estructura

- `cmd/verify-d2/main.go` — punto de entrada CLI (package `main`)
- `cmd/verify-evidence-pack/main.go` — verificación de Evidence Pack con sello de retención Ed25519
- `internal/d2note/` — librería de parsing y verificación (package `d2note`)
  - `note.go` — parseo de nota D2, cuerpo canónico, firmas, CRLF→LF, `CargarPolicy`, `TrustedReceiptKeys`, `MergeWitnessKeysIntoPolicy`
  - `crypto.go` — `DerivarKeyID`, `DecodificarPayload`, `VerificarEd25519`, `TipoDePayload`, `EmDash`, `ValidarWitnessID`, `ClavePublicaDesdeHex`
  - `verify.go` — quórum 2-of-3 (`VerificarQuorum`), `VerificarRootContraJSON`, `LeafIndexValido`
  - `evidence_pack.go` — `VerifyEvidencePackStrict`, `VerifyRetentionSeal`, `ParseEvidencePackDocument`
  - `note_test.go` — tests con `testing` estándar y `t.TempDir()` para bundles
- `mcp-server/main.go` — servidor MCP Go sobre stdio (JSON-RPC 2.0) que expone `verify_d2`, `verify_evidence_pack` y `explain_verdict` como herramientas de solo lectura, con fail-closed obligatorio cuando falten claves de confianza
- `mcp-server/main_test.go` — pruebas unitarias del servidor MCP (vectores negativos obligatorios)
- `{typescript,python,csharp,java,c,swift}/mcp-server/` — los otros 6 servidores MCP (total: 7 lenguajes; `typescript/mcp-server/` usa `vitest ^5.1.2`)

## Servidor MCP (`mcp-server/`)

El servidor MCP se ejecuta sobre stdio y expone tres herramientas de solo lectura:

### Flags de inicio

- `--trusted-key HEX` (repeatable): clave pública Ed25519 de confianza (64 chars hex, 32 bytes, no-cero). Configura las anclas de confianza del servidor. Nunca se reciben como argumento del modelo.
- `--trusted-policy PATH`: archivo JSON de política con `receipt_keys`, `logs` y `witnesses`. Se fusiona con las claves `--trusted-key`.
- `--parse-only`: parsea flags y sale (auto-test).

### Herramientas MCP

| Herramienta | Descripción |
|---|---|
| `verify_d2` | Verificación offline D2/C2SP sobre un bundle/checkpoint. Parámetros: `bundle_dir` (req), `witness_keys_dir`, `policy_file`, `allow_unverified`, `json`. |
| `verify_evidence_pack` | Verificación de Evidence Pack con sello de retención Ed25519. Parámetros: `pack_dir` (req), `policy_file`, `trust_keys_dir`, `allow_unverified`, `json`. |
| `explain_verdict` | Traduce un código de salida o estado a lenguaje natural. Parámetros: `exit_code` o `status`. |

### Reglas de seguridad (fail-closed)

- Las claves de confianza se configuran solo en el servidor (flags de inicio), nunca se inyectan desde el modelo.
- Sin trusted keys ni `--trusted-policy`, `verify_d2` y `verify_evidence_pack` devuelven `UNVERIFIED`/`FAIL` con salida ≠ 0, nunca `OK`/0.
- Con `--allow-unverified` y sin claves, el estado es `UNVERIFIED` con salida ≠ 0.
- `verify_d2` requiere que `receipt.publicKeyHex` coincida con una trusted key del servidor; sin trusted keys o clave no coincidente → `exit_code 18` o `17`.
- `verify_evidence_pack` rechaza paquetes fabricados (sin recibos firmados, sin sello de retención válido) → `exit_code 18` o `10`.

## Convenciones técnicas

- **Payloads D2:** `68 B` (`0x01` firma de log), `76 B` (`0x04` Ed25519 testigo: `key_id[4] || timestamp[8] || signature[64]`; 64 B crudo rechazado con exit `4` por `SEC5`), `2432 B` (`0x06` ML-DSA-44: `key_id[4] || timestamp[8] || signature[2420]`, clave pública `1312 B`).
- **Mensaje firmado:** `<origin>\n<tree_size>\n<root_b64>\n` (normalizando CRLF→LF).
- **Vectores compartidos:** 24 casos generados con `go run ./tools/gen-vectors [-seed <hex>] [-variants <n>] [-out <dir>]` en `testdata/vectors/manifest.json`.
- **`.atl/`** es infraestructura de OpenCode, no parte del proyecto.
- Módulo Go: `github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp`, Go 1.27, solo stdlib (sin `go.sum`).
- **CI (`.github/workflows/ci.yml`):** 8 jobs (`go`, `typescript`, `python`, `csharp`, `java`, `c`, `swift` y `cross-client-matrix`). `README.md` tiene instrucciones de uso.
- Especificación: `docs/especificacion-cliente-verificador-go-d2-c2sp.md`.
- Tareas ODD: `odd/tasks/cliente-verificador-go-d2-c2sp.md`.
