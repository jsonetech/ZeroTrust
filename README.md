# ZeroTrust — Clientes Verificadores Offline D2/C2SP (Multi-Lenguaje)

[![NexusZT production attestations](https://nexus-zt-attestation-counter.sonet-bcn.workers.dev/v1/counter/badge.svg)](https://github.com/jsonetech/NexusZT/blob/main/docs/attestation-counter.md)

Repositorio independiente de NexusZT que implementa **verificadores offline** de notas de checkpoint D2/C2SP en **7 lenguajes independientes** (**Go, TypeScript, Python, C#, Java, C y Swift**), con **verificación criptográfica real Ed25519 y ML-DSA-44 (FIPS 204)** en todos los clientes, sin stubs ni placeholders y sin depender de binarios ni librerías Rust de NexusZT.

---

## 1. Propósito, alcance y garantías

Cada cliente lee artefactos generados por NexusZT (`checkpoint.note`, `checkpoint.json`, `root.bin`, `witness-keys/*.hex` y archivos JSON de política `--policy`) y decide de forma determinista y offline si un checkpoint es válido bajo las reglas D2/C2SP:

- **Independencia total:** ninguno importa ni invoca código de NexusZT ni delega en el cliente Go.
- **Criptografía real en los 7 ecosistemas:** Ed25519 (RFC 8032) + ML-DSA-44 (FIPS 204, `public_key = 1312 B`, `signature = 2420 B`, `payload = 2432 B`).
- **Fail-closed estricto:** ante ambigüedad de formato, padding base64 no canónico, firma inválida, desajuste contra `root.bin`/`checkpoint.json` o quórum insuficiente, el verificador falla con código de salida distinto de `0`.
- **Sin fail-open:** si se proveen claves (por `--policy` o `witness-keys/`) pero ninguna verifica criptográficamente (`cosignatures >= 2 && verified == 0 && keysProvided`), el veredicto es `FAIL` con exit code `17`.

### Garantías implementadas (`B1–B3`, `S1`, `S3`, Seguridad)

| ID | Garantía | Comportamiento exacto |
|---|---|---|
| **B1** | Firma de log obligatoria | Si `--policy` declara un `logs[]` para `note.origin`, la nota **debe** incluir una firma `0x01` válida con `witness_id == origin` sobre el cuerpo canónico; si falta → exit `18`, si es inválida → exit `10`. |
| **B2** | Quórum por operador distinto | Las cosignaturas válidas (`0x04` / `0x06`) se deduplican por `witnesses[].operator`, no por `witness_id`. Dos testigos del mismo operador cuentan como `1`. |
| **B3** | Orígenes personalizados | Cualquier origen no-legacy (`!strings.HasPrefix(origin, "nexus-zt.tlog/v1/")`) se acepta en el parseo; si hay política, debe coincidir exactamente por string con `logs[].origin`. |
| **S1** | Claves hex o base64 C2SP | `logs[].public_key` (32 B) y `witnesses[].vkey` (32 B Ed25519 o 1312 B ML-DSA-44), así como archivos `witness-keys/*.hex`, aceptan tanto hex como base64 RFC 4648 estricto. |
| **S3** | Origen legacy (`nexus-zt.tlog/v1/`) | Se parsea y marca `legacy = true` sin error sintáctico, pero **no es witnessed**; devuelve `FAIL` con exit code `17`. |
| **Security** | Fix de fail-open | `cosignatures >= 2 && verified == 0 && keysProvided` → `FAIL` (exit `17`). Solo se emite `WARNING` (exit `0`) cuando `keysProvided == false` (no se aportó ni `--policy` ni `witness-keys/`). |

---

## 2. Especificación técnica del formato D2/C2SP

### 2.1 Estructura de `checkpoint.note`

Archivo UTF-8 (sin BOM). Antes de parsear, todos los finales de línea se normalizan (`\r\n` → `\n`, `\r` suelto → `\n`), y si existe una línea vacía final tras el último `\n`, se descarta para el conteo de líneas:

```text
nexus-zt.log/<64-hex-minusculas>
<tree_size decimal u64>
<root_b64 RFC 4648 con padding =>

— <witness_id> <base64_payload>
— <witness_id> <base64_payload>
```

#### Cuerpo canónico (líneas 1–3)

Los bytes exactos del cuerpo canónico (firmados directamente por el log `0x01`) son:

```text
<origin>\n<tree_size>\n<root_b64>\n
```

Las cosignaturas de testigo (`0x04` y `0x06`) firman con separación de dominio C2SP usando el timestamp entero big-endian embebido en el payload:

```text
cosignature/v1\ntime <timestamp>\n<origin>\n<tree_size>\n<root_b64>\n
```

Reglas de validación:
1. **`origin` (línea 1):** si comienza por `nexus-zt.tlog/v1/`, se marca `is_legacy = true`. En otro caso, se conserva el string exacto.
2. **`tree_size` (línea 2):** entero decimal ASCII `u64` (`0 <= tree_size <= 2^64 - 1`), no vacío, solo dígitos `[0-9]`, sin ceros a la izquierda salvo `"0"`.
3. **`root_b64` (línea 3):** base64 RFC 4648 estricto (sin espacios, múltiplos de 4, padding `=` canónico validado por re-codificación) que decodifica a exactamente **32 bytes**.

#### Separador y líneas de firma (línea 4+)

- Si hay líneas posteriores a la 3, la **línea 4** debe estar vacía (o solo espacios en blanco). En caso contrario → error de formato (exit `4`).
- Desde la línea 5 en adelante:
  - No se permiten líneas vacías dentro de la sección de firmas (exit `4`).
  - Cada línea debe iniciar exactamente por **em-dash U+2014** (`\u2014`, UTF-8 `E2 80 94`) seguido de espacio ASCII `0x20` (`"— "`). Prefijos como `"-- "` fallan con exit `4`.
  - Formato: `— <witness_id> <base64_payload>`. `witness_id` no puede ser vacío ni contener espacios, `\t`, `\r`, `\n`.
  - `witness_id` duplicados se ignoran tras la primera aparición válida.

### 2.2 Clasificación estricta de payloads por longitud

| Longitud decodada | Tipo | Algoritmo | Estructura del payload | Mensaje verificado |
|---|---|---|---|---|
| **68 bytes** | `0x01` | Ed25519 (Log) | `key_id[0:4] \|\| signature[4:68]` | `canonical_text` |
| **76 bytes** | `0x04` | Ed25519 (Testigo) | `key_id[0:4] \|\| timestamp[4:12] \|\| signature[12:76]` (`64 B`) | `cosignature/v1\ntime <ts>\n` + `canonical_text` |
| **2432 bytes** | `0x06` | ML-DSA-44 (FIPS 204) | `key_id[0:4] \|\| timestamp[4:12] \|\| signature[12:2432]` (`2420 B`) | `cosignature/v1\ntime <ts>\n` + `canonical_text` |
| Cualquier otra | — | Inválido | Rechazado | Exit `4` |

### 2.3 Derivación de `key_id`

```text
key_id = SHA-256(name || 0x0A || type_byte || public_key)[0:4]
```

- `name`: bytes UTF-8 de `witness_id` (o `origin` para firma de log `0x01`).
- `0x0A`: byte literal newline.
- `type_byte`: `0x01`, `0x04` o `0x06`.
- `public_key`: bytes crudos de la clave (`32 B` Ed25519 para `0x01`/`0x04`, o `1312 B` ML-DSA-44 para `0x06`).

Cada `key_id` embebido en `0x01`, `0x04` y `0x06` se valida en tiempo constante contra la clave pública configurada antes de contar la firma. Las firmas `0x01` nunca se cuentan como cosignaturas de testigo, y un operador solo suma al quórum B2 **después** de que su firma verifique criptográficamente.

### 2.4 Archivos de bundle y política

- **`checkpoint.json`**: `{"root": "<64 hex lowercase>", "tree_size": <u64>, "leaf_index": <u64>}` con `leaf_index < tree_size`.
- **`root.bin`**: exactamente 32 bytes binarios; debe coincidir byte a byte con el `root_b64` decodado de `checkpoint.note`.
- **`witness-keys/*.hex`**: archivos `<witness_id>.hex` con clave pública Ed25519 (32 B) o ML-DSA-44 (1312 B) en hex o base64 (se normalizan `\r`/`\n` y espacios; archivos no `.hex` o inválidos se ignoran).
- **`--policy <file>`**:
  ```json
  {
    "policy_version": 1,
    "logs": [
      {
        "origin": "nexus-zt.log/303132...",
        "key_id": "b62e867f",
        "public_key": "<64 hex o 44 base64>"
      }
    ],
    "witnesses": [
      {
        "name": "w-ed1",
        "operator": "org-a",
        "vkey": "<hex o base64: 32B Ed25519 o 1312B ML-DSA-44>"
      }
    ]
  }
  ```

---

## 3. Contrato CLI unificado y códigos de salida

Todos los clientes soportan ambos modos de invocación (con subcomando opcional `verify` y salida `--json`):

```text
verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json]
verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--json]
```

### Códigos de salida deterministas

| Código | Constante | Significado |
|---|---|---|
| `0` | `EXIT_OK` | Verificación `OK` (quórum válido) o `WARNING` (sin claves provistas) |
| `2` | `EXIT_USAGE` | Error de argumentos o flags CLI |
| `3` | `EXIT_READ` | Error de lectura de archivo o directorio (`policy`, `checkpoint.json`, `root.bin`, `checkpoint.note`, `witness-keys`) |
| `4` | `EXIT_FORMAT` | Error de formato (nota truncada, base64 no canónico, sin separador, prefijo distinto a `— `, `leaf_index >= tree_size`, JSON inválido) |
| `10` | `EXIT_CRYPTO` | Error criptográfico o de integridad (`log signature invalid`, `root differs`, `tree_size differs`) |
| `17` | `EXIT_QUORUM` | Quórum insuficiente (`verified < 2`, mismo operador, fail-open con claves provistas, `nexus-zt.tlog/v1/` legacy) |
| `18` | `EXIT_POLICY` | Incumplimiento de política (`LogVkey` declarado en política pero falta firma de log en la nota) |

### Salida `--json` (`VerdictOutput`)

```json
{
  "ok": true,
  "status": "OK",
  "exit_code": 0,
  "origin": "nexus-zt.log/303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
  "tree_size": 12,
  "root": "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
  "cosignatures": 2,
  "verified": 2,
  "legacy": false,
  "log_verified": false,
  "message": "OK: checkpoint.note binds tree_size 12 and root ... (2 cosignatures verified offline)"
}
```

---

## 4. Matriz de clientes e implementación criptográfica

| Lenguaje | Ruta | Runtime / Compilador | SHA-256 | Ed25519 | ML-DSA-44 (FIPS 204) |
|---|---|---|---|---|---|
| **Go** | [cmd/verify-d2/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/cmd/verify-d2/main.go), [internal/d2note/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/internal/d2note/crypto.go) | Go `1.27+` | `crypto/sha256` | `crypto/ed25519` | `crypto/mldsa` (stdlib Go 1.27) |
| **TypeScript** | [typescript/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/typescript/package.json) | Node `26.15.1` (`>=26.0.0`) | `@noble/hashes` | `@noble/ed25519` | `@noble/post-quantum` (`ml_dsa44`) |
| **Python** | [python/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/python/pyproject.toml) | Python `3.11+` (`3.15.3`) | `hashlib` | `cryptography` | `dilithium-py` (`ML_DSA_44`) |
| **C#** | [csharp/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/csharp/D2Note.Verify.csproj) | .NET `11.0` | `System.Security.Cryptography.SHA256` | `BouncyCastle.Cryptography` (`2.6.2`) | `BouncyCastle.Cryptography` (`MLDsaSigner`) |
| **Java** | [java/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/java/pom.xml) | OpenJDK `21` (`source/target 17`) | `java.security.MessageDigest` | `bcprov-jdk18on` (`1.80`) | `org.bouncycastle.pqc.crypto.mldsa.MLDSASigner` |
| **C** | [c/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/c/CMakeLists.txt) | GCC `16.2` / C11 (`-Wall -Wextra -Werror`) | `OpenSSL` (`EVP_sha256`) | `libsodium` (`1.0.22`) | `liboqs` (`0.12.0`, `OQS_SIG_alg_ml_dsa_44`) |
| **Swift** | [swift/](file:///c:/Users/sonet/Documents/GitHub/ZeroTrust/swift/Package.swift) | Swift `6.4.4` | `CryptoKit` (Apple) / `COpenSSL` (Linux) | `CryptoKit` (Apple) / `CSodium` (Linux) | `COQS` (`liboqs 0.12.0`) |

---

## 5. Estructura del repositorio

```text
ZeroTrust/
├── go.mod / go.sum                      # Módulo Go principal (Go 1.27)
├── cmd/verify-d2/                       # CLI Go (main.go, main_test.go)
├── internal/d2note/                     # Librería Go (crypto.go, note.go, verify.go, note_test.go)
├── typescript/                          # Cliente TypeScript (Node >=26, Vitest)
├── python/                              # Cliente Python (pyproject.toml, pytest)
├── csharp/                              # Cliente C# (.NET 11, xUnit)
├── java/                                # Cliente Java (Maven, JUnit 5)
├── c/                                   # Cliente C11 (CMake, OpenSSL + libsodium + liboqs)
├── swift/                               # Cliente Swift 6.4 (SwiftPM, COQS/CSodium/COpenSSL)
├── testdata/vectors/manifest.json       # 16 vectores compartidos (Ed25519 + ML-DSA-44 real)
├── tools/
│   ├── gen-vectors/main.go              # Generador determinista de vectores desde Go 1.27
│   └── verify-all-clients.py            # Verificador cruzado e2e de todos los CLIs
├── docs/
│   ├── especificacion-cliente-verificador-go-d2-c2sp.md
│   ├── arquitectura-clientes-independientes.md
│   └── NexusZT-especificación-descentralizar-confianza.md
├── AGENTS.md
└── README.md
```

---

## 6. Compilación, ejecución y pruebas

### Vectores compartidos y verificación cruzada

```bash
# Regenerar testdata/vectors/manifest.json desde Go 1.27
go run ./tools/gen-vectors

# Verificación cruzada e2e en Windows (Go, TypeScript, Python, C#)
python tools/verify-all-clients.py windows

# Verificación cruzada e2e en Kali-Linux WSL2 (C, Swift)
wsl -d kali-linux -- python3 /mnt/c/Users/sonet/Documents/GitHub/ZeroTrust/tools/verify-all-clients.py wsl
```

### Comandos por lenguaje

- **Go:**
  ```bash
  go vet ./... && go test -v ./...
  go run ./cmd/verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json]
  ```
- **TypeScript (Node 26.15.1):**
  ```bash
  cd typescript && npm install && npm run build && npm test
  node dist/cli.js --note ../testdata/... --policy ... --json
  ```
- **Python:**
  ```bash
  cd python && python -m pip install -e ".[dev]" && python -m pytest -v
  python -m d2note --note ... --policy ... --json
  ```
- **C# (.NET 11):**
  ```bash
  cd csharp && dotnet test D2Note.Verify.Tests.csproj
  dotnet run --project D2Note.Verify.csproj -- --note ... --policy ... --json
  ```
- **Java (Maven en Kali WSL2 / Linux):**
  ```bash
  cd java && mvn test -B
  ```
- **C (CMake + Ninja en Kali WSL2):**
  ```bash
  cmake -S c -B /tmp/d2note-c-build -GNinja
  cmake --build /tmp/d2note-c-build
  ctest --test-dir /tmp/d2note-c-build --output-on-failure
  ```
- **Swift (Swift 6.4.4 en Kali WSL2):**
  ```bash
  cd swift
  PKG_CONFIG_PATH=/usr/local/lib/pkgconfig /opt/swift-6.4.4/usr/bin/swift test --scratch-path /tmp/d2note-swift-build-644
  ```

## License

Licensed under the **Apache License, Version 2.0** (`LICENSE`), copyright `jsonetech`.
See [`NOTICE`](NOTICE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for attribution and third-party dependency details.
