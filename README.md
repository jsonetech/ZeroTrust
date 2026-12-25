# ZeroTrust — Cliente Verificador Externo D2/C2SP (Go)

Repositorio independiente de NexusZT que implementa un **verificador offline** de notas de checkpoint D2/C2SP escrito en Go puro (solo stdlib). Lee archivos generados por NexusZT (checkpoint notes, bundle directories, witness keys, políticas de confianza) y decide de forma determinista si una nota de checkpoint es válida según las reglas D2/C2SP, sin depender de ninguna librería ni binario de NexusZT.

---

## Propósito y objetivo

El objetivo de este repositorio es proporcionar un **cliente verificador externo e independiente** del protocolo D2 (C2SP-compatible checkpoints) definido en NexusZT (BLUEPRINT v3.0, secciones 2 y 8). Permite a cualquier parte interesada, sin acceso al código Rust de NexusZT, verificar de forma offline y autónoma:

1. Que una nota de checkpoint D2 tiene el formato correcto (origen opaco, separador en blanco, líneas de firma con em-dash U+2014, clasificación de payloads por longitud 68/64/114 bytes).
2. Que el cuerpo canónico de la nota (`<origin>\n<tree_size>\n<root_b64>\n`) coincide con el `root.bin` y `checkpoint.json` del bundle.
3. Que se cumple el quórum de 2 de 3 **operadores distintos** con cosignaturas Ed25519 (tipo `0x04`) verificadas criptográficamente.
4. Que, cuando una política de confianza declara una clave de log (`LogVkey`), la firma del log (tipo `0x01`) está presente y verifica contra dicha clave (garantía G2/B1).
5. Que no existen fallos abiertos (fail-open): si se proporcionan claves de testigo pero ninguna verifica, el verificador falla cerrado con código de salida 1.

Este cliente es consumido por agentes o procesos externos que necesitan validar de forma independiente la integridad y el testigo de checkpoints producidos por NexusZT, sin confiar en el propio servidor que los genera.

---

## Alcance y límites

**Este cliente:**

- **No depende de NexusZT** ni de ninguna de sus librerías Rust.
- **No ejecuta código de NexusZT.** Solo lee archivos generados por NexusZT.
- Es un **verificador offline**: dado un directorio de bundle y opcionalmente un directorio de claves de testigo y/o un archivo de política, decide si la nota es válida.
- **Falla cerrado (fail-closed):** ante cualquier ambiguedad, firma inválida, quórum insuficiente, split-view detectado o formato desconocido, devuelve error y no emite veredicto de éxito.

**Este cliente NO:**

- No genera notas de checkpoint (eso lo hace el gateway de NexusZT).
- No verifica ML-DSA-44 criptográficamente offline (FIPS 204 requiere librerías no incluidas por defecto; solo cuenta la presencia de cosignaturas tipo `0x06`).
- No gestiona claves privadas ni realiza firmado.
- No tiene acceso a red ni a servicios de NexusZT.

---

## Relación con NexusZT

| Concepto | NexusZT (Rust) | ZeroTrust (Go, este repo) |
|----------|---------------|---------------------------|
| Módulo D2 puro | `crates/nexus-verify/src/checkpoint_note.rs` | `internal/d2note/` (independiente) |
| Adaptador gateway | `crates/nexus-gateway/src/anchor/checkpoint_note.rs` | N/A (este cliente no publica notas) |
| Verificador offline bundle | `scripts/anchor/verify-bundle.sh` | `cmd/verify-d2/main.go` |
| Pruebas de integración | `crates/nexus-gateway/tests/f5_trust_anchoring.rs` | `internal/d2note/note_test.go` |
| CLI verificación | `nexus-verify --checkpoint` | `verify-d2 --policy` |
| Wasm verification | `nexus_verify_wasm.wasm` | N/A |

Este cliente implementa las garantías **G2–G5** del NexusZT auditado (firma de log obligatoria, quórum por operador, orígenes personalizados, claves hex/C2SP, corrección de texto de operadores) reflectidas en el lado del cliente externo como **B1–B3, S1, S3 y fix de fail-open**.

---

## Formato del checkpoint note D2

Una nota de checkpoint D2 es un archivo de texto UTF-8 (sin BOM) con la siguiente estructura:

```
nexus-zt.log/<64-hex-minusculas>
<tree_size decimal>
<root_b64 RFC4648>

— <witness_id> <base64_payload_68_bytes>
— <witness_id> <base64_payload_64_bytes>
— <witness_id> <base64_payload_114_bytes>
```

### Cuerpo canónico (líneas 1–3)

Las tres primeras líneas forman el **cuerpo canónico** que se firma y que un verificador offline debe recomputar exactamente:

| Línea | Campo | Formato | Reglas |
|-------|-------|---------|--------|
| 1 | `origin` | `nexus-zt.log/<hex64>` u origen declarado en política | Prefijo `nexus-zt.log/` + exactamente 64 chars hex minúsculos `[0-9a-f]`, o cualquier origen no-legacy declarado en la política (`--policy`). |
| 2 | `tree_size` | decimal u64 canónico | Sin ceros iniciales (salvo `"0"`). Solo dígitos ASCII. |
| 3 | `root_b64` | base64 RFC 4648 con padding `=` | 32 bytes decodificados. Debe coincidir byte a byte con `root.bin`. |

Los bytes exactos que se firman son:

```
<origin>\n<tree_size>\n<root_b64>\n
```

### Separador (línea 4)

Una línea en blanco separa el cuerpo canónico de las líneas de firma. Es obligatoria cuando hay al menos una línea de firma.

### Líneas de firma (a partir de la línea 5)

Cada línea tiene el formato:

```
— <witness_id> <base64_payload>
```

Donde `—` es **em-dash U+2014** (no guion medio `-`), seguido de un espacio ASCII `0x20`.

El payload se decodifica y se clasifica por longitud:

| Longitud (bytes) | Tipo | Significado | Estructura interna | Verificación criptográfica offline |
|------------------|------|-------------|---------------------|------------------------------------|
| 68 | `0x01` Log signature | Firma del log | `key_id[0:4] || signature[4:68]` | **Sí** — con `LogVkey` de la política (garantía B1). |
| 64 | `0x04` Ed25519 cosignature | Cosignatura testigo | `signature[0:64]` (puro Ed25519) | **Sí** — con `crypto/ed25519` de stdlib Go sobre el cuerpo canónico. |
| 114 | `0x06` ML-DSA-44 cosignature | Cosignatura ML-DSA-44 | `key_id[0:4] || timestamp[4:12] || signature[12:114]` | **No** — solo se cuenta su presencia. |
| Otro | — | Inválido | — | Falla la verificación de esa línea. |

### key_id

```
key_id = SHA-256(name || 0x0A || type || public_key)[0:4]
```

### Formato legacy (`nexus-zt.tlog/v1/`)

Se reconoce sintácticamente pero **no es WITNESSED** (no aplica quórum D2). El cliente devuelve error `LegacyNotWitnessed` y código de salida 2.

---

## Formato de checkpoint.json y root.bin

### checkpoint.json

```json
{
  "root": "2f1774895bcfee5766824504c1125ceb82ac73716279bb9c97c6778e40e91b23",
  "tree_size": 4,
  "leaf_index": 3
}
```

| Campo | Tipo | Reglas |
|-------|------|--------|
| `root` | string (64 hex minúsculos) | 32 bytes del checkpoint root en hexadecimal, sin prefijo `0x`. |
| `tree_size` | integer | Entero ≥ 0. Cantidad de hojas en el árbol Merkle. |
| `leaf_index` | integer | Entero ≥ 0. Índice de la hoja de este recibo en el árbol. Debe ser menor que `tree_size`. |

### root.bin

- Tamaño: exactamente 32 bytes binarios crudos.
- Contenido: el checkpoint root en formato raw bytes (no hex, no base64).
- Comparación: los 32 bytes decodificados de `root_b64` en `checkpoint.note` deben coincidir byte a byte con `root.bin`.

---

## Formato de política de confianza (`--policy`)

El archivo de política JSON declara las anclas de confianza del verificador:

```json
{
  "policy_version": 1,
  "logs": [
    {
      "origin": "nexus-zt.log/026fc78573d5e3c8d2b8b60611a27344",
      "key_id": "b62e867f",
      "public_key": "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1"
    }
  ],
  "witnesses": [
    {
      "name": "w-a",
      "operator": "org-a",
      "vkey": "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1"
    },
    {
      "name": "w-b",
      "operator": "org-b",
      "vkey": "AQIDBAUGBwgJCgsMDQ4PEBESExQ=" 
    }
  ]
}
```

| Campo | Tipo | Reglas |
|-------|------|--------|
| `policy_version` | uint32 | Solo `1` es aceptado. |
| `logs[].origin` | string | Origen del log (exacto match con `note.Origin`). Puede ser cualquier string no-legacy. |
| `logs[].key_id` | string | 8 chars hex (4 bytes) del `key_id` del log. |
| `logs[].public_key` | string | 32 bytes Ed25519 en hex (64 chars) o base64 C2SP (44 chars). |
| `witnesses[].name` | string | `witness_id` usado en las líneas de firma. |
| `witnesses[].operator` | string | Identificador del operador para dedupe de quórum (garantía B2). |
| `witnesses[].vkey` | string | 32 bytes Ed25519 en hex o base64 C2SP. |

### Garantías implementadas mediante la política

- **B1 — Firma del log obligatoria:** si la política declara un `LogVkey` para el `origin` de la nota, la nota **debe** contener una firma de log (tipo `0x01`) válida sobre el cuerpo canónico con la clave pública declarada. Falta o inválida => `witnessed = false`, exit 1.
- **B2 — Quórum por operador:** las cosignaturas verificadas se deduplican por `operator_id`, no por `witness_id`. Se requieren al menos 2 operadores distintos.
- **B3 — Orígenes personalizados:** cualquier origen no-legacy declarado en la política se acepta (no solo `nexus-zt.log/...`).
- **S1 — Claves hex o base64 C2SP:** `vkey` y `public_key` aceptan tanto hex-32-byte como base64 C2SP.

---

## Quórum 2-of-3 y seguridad

### Reglas de quórum

Una nota D2 es válida solo si se cumplen **ambas** condiciones:

1. Al menos **2 cosignaturas distintas** de testigos están presentes (`cosignatures >= 2`).
2. De las cosignaturas Ed25519 (tipo `0x04`) para las que se disponga de clave pública (vía `witness-keys/` o `--policy`), al menos **2 deben verificar criptográficamente** contra el cuerpo canónico (`verified >= 2`).
3. Las 2 cosignaturas verificadas deben provenir de **operadores distintos** (garantía B2).

### Ejemplos

| Escenario | cosignatures | verified | Operadores distintos | Veredicto | Exit code |
|-----------|-------------|----------|----------------------|-----------|-----------|
| 2 testigos Ed25519, ambos verifican, 2 operadores | 2 | 2 | 2 | OK | 0 |
| 3 testigos, 2 claves verifican, 3 operadores | 3 | 2 | 3 | OK | 0 |
| 2 testigos, 1 verifica, 1 ML-DSA-44 | 2 | 1 | 2 | FAIL | 1 |
| 2 testigos con Log signature, sin claves Ed25519 | 2 | 0 | 1 | FAIL | 1 |
| 2 testigos, mismo operador, ambos verifican | 2 | 2 | 1 | FAIL | 1 |
| 2 testigos, claves provistas, ninguna verifica | 2 | 0 | 2 | FAIL (fail-open fixed) | 1 |

### Fix de fail-open (seguridad)

Antes de la corrección, `cosignatures >= 2 && verified == 0` con claves provistas devolvía `WARNING` (exit 0). Ahora devuelve **FAIL** (exit 1), porque no se puede distinguir "no hay claves" de "claves presentes pero ninguna verifica".

---

## Uso del CLI

```
verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>]
```

### Argumentos

| Argumento | Descripción | Obligatorio |
|-----------|-------------|-------------|
| `<bundle-dir>` | Directorio con `checkpoint.json`, `root.bin` y `checkpoint.note` | Sí |
| `[witness-keys-dir]` | Directorio con archivos `<witness_id>.hex` (32 bytes hex = 64 chars) | No |
| `--policy <file>` | Archivo de política JSON con `logs` y `witnesses` | No |

### Ejemplos

**Verificación básica (solo cuerpo canónico, sin claves):**
```bash
go run ./cmd/verify-d2 ./bundle
# Salida: FAIL: checkpoint.note needs at least 2 witness cosignatures, found 0
# Exit code: 1
```

**Con claves de testigo (verificación criptográfica Ed25519):**
```bash
go run ./cmd/verify-d2 ./bundle ./witness-keys
```

**Con política de confianza (firma de log obligatoria, quórum por operador):**
```bash
go run ./cmd/verify-d2 ./bundle ./witness-keys --policy ./policy.json
```

**Binario compilado:**
```bash
go build -o verify-d2 ./cmd/verify-d2
./verify-d2 ./bundle ./witness-keys --policy ./policy.json
```

### Códigos de salida

| Código | Significado |
|--------|-------------|
| `0` | OK (verificación exitosa) o WARNING (cosignaturas presentes sin claves disponibles) |
| `1` | Fallo de verificación (quórum insuficiente, firma inválida, root mismatch, formato malformed, etc.) |
| `2` | Formato legacy `nexus-zt.tlog/v1/` detectado (no es D2) |

Todos los errores se escriben en stderr con prefijo `FAIL:`.

---

## Estructura del proyecto

```
ZeroTrust/
├── go.mod                          # module github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp, go 1.27
├── go.sum
├── README.md                       # este documento
├── AGENTS.md                       # instrucciones para agentes de código
├── docs/
│   └── especificacion-cliente-verificador-go-d2-c2sp.md  # especificación técnica completa
├── odd/
│   └── tasks/
│       └── cliente-verificador-go-d2-c2sp.md             # tareas ODD (Organic Driven Development)
├── cmd/
│   └── verify-d2/
│       └── main.go               # punto de entrada CLI (package main)
└── internal/
    └── d2note/
        ├── note.go               # parseo de nota D2, cuerpo canónico, firmas, CRLF→LF, CargarPolicy
        ├── crypto.go             # DerivarKeyID, DecodificarPayload, VerificarEd25519, TipoDePayload, ClavePublicaDesdeHexOBase64
        ├── verify.go             # VerificarQuorum (quórum 2-of-3, fail-open fix), VerificarRootContraJSON, LeafIndexValido
        └── note_test.go          # tests (testing estándar de Go, t.TempDir para bundles)
```

`.atl/` es infraestructura de OpenCode (skill registry), no parte del proyecto.

---

## API pública del paquete `internal/d2note`

### Structs

```go
type CheckpointNote struct {
    Origin                  string
    TreeSize                uint64
    Root                    []byte // 32 bytes
    CanonicalText           []byte // <origin>\n<tree_size>\n<root_b64>\n
    LogSignature            *LogSignature
    LogSignatureVerified    bool
    Cosignatures            []Cosignature
    IsLegacy                bool
    OperatorsDistinctCount  int
}

type LogSignature struct {
    WitnessID string // debe ser igual a Origin
    KeyID     []byte // 4 bytes
    Signature []byte // 64 bytes
}

type Cosignature struct {
    WitnessID  string
    Type       byte // 0x04 Ed25519, 0x06 ML-DSA-44
    KeyID      []byte // 4 bytes (para 0x04 y 0x06)
    Timestamp  []byte // 8 bytes big-endian (solo 0x06)
    Signature  []byte // 64 bytes (0x04) o 102 bytes (0x06)
    Payload    []byte // payload completo decodado
    Verified   bool   // solo para 0x04
}

type LogVkey struct {
    Origin    string
    KeyID     []byte // 4 bytes
    PublicKey []byte // 32 bytes Ed25519
}

type WitnessPolicy struct {
    Name      string
    Operator  string
    PublicKey []byte // 32 bytes Ed25519
}

type Policy struct {
    LogVkeys  []LogVkey
    Witnesses []WitnessPolicy
}
```

### Funciones públicas

```go
// ParseNotaD2 parsea el texto completo de una nota D2.
func ParseNotaD2(text string) (*CheckpointNote, error)

// ValidarCuerpoCanonico valida las 3 primeras líneas (origin, tree_size, root_b64).
func ValidarCuerpoCanonico(lines []string) (*CheckpointNote, error)

// ProcesarFirmas procesa las líneas de firma aplicando B1, B2 y S1.
func ProcesarFirmas(note *CheckpointNote, lines []string, policy *Policy) error

// VerificarQuorum aplica las reglas de quórum 2-of-3 y devuelve el veredicto.
func VerificarQuorum(note *CheckpointNote, policy *Policy, logSignatureVerified bool, keysProvided bool) (veredicto string, exitCode int, err error)

// DerivarKeyID computa key_id = SHA-256(name || 0x0A || type || public_key)[0:4].
func DerivarKeyID(name string, typ byte, publicKey []byte) []byte

// ClavePublicaDesdeHexOBase64 decodifica clave pública desde hex o base64 C2SP (S1).
func ClavePublicaDesdeHexOBase64(val string) ([]byte, error)

// CargarPolicy carga un archivo de política JSON.
func CargarPolicy(path string) (*Policy, error)
```

### Métodos de CheckpointNote

```go
// CosignaturasDistintas devuelve el número de operadores distintos (B2).
func (n *CheckpointNote) CosignaturasDistintas() int

// CosignaturasVerificadas devuelve el número de cosignaturas Ed25519 verificadas con operadores distintos.
func (n *CheckpointNote) CosignaturasVerificadas() int
```

### Métodos de Policy

```go
// LogVkeyForOrigin busca la clave de log declarada para el origen dado (B1).
func (p *Policy) LogVkeyForOrigin(origin string) *LogVkey

// OperatorForWitness devuelve el operador de un witness_id (B2).
func (p *Policy) OperatorForWitness(wid string) string

// WitnessPublicKey devuelve la clave pública de un witness_id.
func (p *Policy) WitnessPublicKey(wid string) []byte
```

---

## Casos de uso y ejemplos de bundles

### Estructura de un bundle válido

```
bundle/
├── checkpoint.json   # {"root":"...","tree_size":4,"leaf_index":2}
├── root.bin          # 32 bytes binarios
└── checkpoint.note   # nota D2 con cuerpo canónico + firmas
```

### Estructura de directorio de claves de testigo

```
witness-keys/
├── w-a.hex   # 64 caracteres hex = 32 bytes clave pública Ed25519
├── w-b.hex
└── w-c.hex
```

### Ejemplo de nota D2 válida (texto)

```
nexus-zt.log/ac3812bccc43a391bb65053a897dcb5a1234567890abcdef1234567890abcdef
5
aGVsbG8gd29ybGQ=

— nexus-zt.log/ac3812bccc43a391bb65053a897dcb5a1234567890abcdef1234567890abcdef <base64(68 bytes log sig)>
— w-a <base64(64 bytes Ed25519 sig)>
— w-b <base64(64 bytes Ed25519 sig)>
```

---

## Manejo de CRLF vs LF (Windows)

El cliente maneja line endings de forma robusta:

- Acepta tanto `\n` (Unix) como `\r\n` (Windows).
- Antes de cualquier parseo, convierte todas las ocurrencias de `\r\n` a `\n` y elimina cualquier `\r` suelto.
- Esta normalización aplica tanto al archivo `checkpoint.note` como a los archivos de claves en `witness-keys/*.hex`.

Justificación: en Windows con `core.autocrlf=true` el checkout es CRLF, lo que puede causar fallos silenciosos en parsers que asumen `\n` exclusivamente.

---

## Comandos OpenSSL para verificación manual

Para verificar una cosignatura Ed25519 con OpenSSL:

```bash
# 1. Crear DER SubjectPublicKeyInfo para Ed25519
printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > witness.der
printf '%s' "$(cat witness-keys/w-a.hex | tr -d '\r\n')" | xxd -r -p >> witness.der

# 2. Convertir DER a PEM
openssl pkey -pubin -inform DER -in witness.der -out witness.pem

# 3. Preparar el cuerpo canónico (primeras 3 líneas de checkpoint.note)
head -n 3 checkpoint.note > note.body

# 4. Decodificar la cosignatura base64 a binario
printf '%s' "<base64_cosignature>" | openssl enc -d -base64 -A -out cosig.bin

# 5. Verificar
openssl pkeyutl -verify -pubin -inkey witness.pem -rawin \
    -in note.body -sigfile cosig.bin
```

Si retorna `Signature Verified Successfully`, la cosignatura es válida.

---

## Limitaciones y alcance

- **ML-DSA-44 (tipo `0x06`)** no se verifica criptográficamente offline en esta versión (FIPS 204 requiere librería externa no incluida por defecto). Solo se cuenta su presencia para `cosignatures`.
- **Split-view** entre múltiples notas no se detecta automáticamente en este CLI (verifica un bundle a la vez). La detección de split-view dentro de un mismo bundle se hace comparando el cuerpo canónico de cada cosignatura Ed25519 con el cuerpo declarado.
- **No hay CI ni pre-commit** configurados en este repositorio.
- **Licencia:** Privado / interno.

---

## Tests

Ejecutar todos los tests:

```bash
go test ./...
```

Ejecutar con verbose:

```bash
go test -v ./internal/d2note/
```

Los tests cubren:
- T1–T13: casos originales de verificación D2 (quórum, legacy, split-view, CRLF, ML-DSA, etc.).
- TestB1_LogSignatureRequerida: política con LogVkey, nota sin firma => exit 1.
- TestB1b_FirmaLogInvalida: firma del log inválida => ProcesarFirmas falla.
- TestB2_DosWitnessesMismoOperador: dos witnesses, un operador => 1 operador distinto => exit 1.
- TestB3_OrigenCustomAceptado: origen personalizado aceptado.
- TestS1_ClaveDesdeBase64C2SP: clave desde base64 C2SP y hex.
- TestSecurity_FailOpenConClaves: claves provistas pero ninguna verifica => exit 1.

---

## Comandos de desarrollo

```bash
go build ./...        # compila todo
go vet ./...          # análisis estático
go test ./...         # todos los tests
go run ./cmd/verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>]
```

---

**Fin de la documentación.** Este README es la fuente de verdad para el propósito, objetivo y operación del cliente verificador ZeroTrust D2/C2SP.
