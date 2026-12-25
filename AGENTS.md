# ZeroTrust — Verificadores Offline D2/C2SP

Repositorio independiente de NexusZT que implementa verificadores offline de notas de checkpoint D2/C2SP en **Go, TypeScript, Python, C#, Java, C y Swift**, con soporte real de **Ed25519** y **ML-DSA-44 (FIPS 204)**.

## Comandos principales

- **Go (Windows):** `go vet ./... && go test -v ./...`
- **TypeScript (Windows, Node 26.15.1):** `cd typescript && npm run build && npm test`
- **Python (Windows, Python 3.15):** `cd python && python -m pytest -v`
- **C# (Windows, .NET 11):** `cd csharp && dotnet test D2Note.Verify.Tests.csproj`
- **Java (Kali WSL2, OpenJDK 21):** `cd java && mvn test -B`
- **C (Kali WSL2, CMake + Ninja + liboqs 0.12.0):** `cmake -S c -B /tmp/d2note-c-build -GNinja && cmake --build /tmp/d2note-c-build && ctest --test-dir /tmp/d2note-c-build --output-on-failure`
- **Swift (Kali WSL2, Swift 6.4.4 + liboqs 0.12.0):** `cd swift && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig /opt/swift-6.4.4/usr/bin/swift test --scratch-path /tmp/d2note-swift-build-644`
- **Cross-check e2e:** `python tools/verify-all-clients.py windows` y en WSL2 `python3 tools/verify-all-clients.py wsl`

## Contrato CLI unificado

`verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json]`  
`verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--json]`

Códigos de salida:
- `0` = `OK` o `WARNING` (sin claves provistas)
- `2` = error de argumentos CLI
- `3` = error de lectura de archivo/directorio
- `4` = error de formato (`checkpoint.note`, `checkpoint.json`, `root.bin`, base64 no canónico)
- `10` = error criptográfico o de integridad (`log signature invalid`, `root differs`)
- `17` = quórum insuficiente, mismo operador, fail-open con claves provistas, o legacy `nexus-zt.tlog/v1/`
- `18` = política incumplida (`LogVkey` declarado pero falta firma de log)

## Convenciones técnicas

- **Payloads D2:** `68 B` (`0x01` firma de log), `64 B` (`0x04` Ed25519), `2432 B` (`0x06` ML-DSA-44: `key_id[4] || timestamp[8] || signature[2420]`, clave pública `1312 B`).
- **Mensaje firmado:** `<origin>\n<tree_size>\n<root_b64>\n` (normalizando CRLF→LF).
- **Vectores compartidos:** generados con `go run ./tools/gen-vectors` en `testdata/vectors/manifest.json`.
- **`.atl/`** es infraestructura de OpenCode, no parte del proyecto.
