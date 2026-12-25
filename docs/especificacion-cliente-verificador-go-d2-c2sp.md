# Especificación Técnica — Cliente Verificador Externo D2/C2SP en Go

**Repositorio:** `https://github.com/jsonetech/ZeroTrust`
**Ruta del documento:** `docs/especificacion-cliente-verificador-go-d2-c2sp.md`
**Lenguaje de implementación:** Go (módulo independiente de NexusZT)
**Estado:** Especificación completa para desarrollo por agente externo
**Versión:** 1.0

---

## 1. Alcance y propósito

Este documento especifica el desarrollo completo de un cliente verificador externo escrito en Go. El cliente:

- **No depende de NexusZT** ni de ninguna de sus librerías Rust.
- **No ejecuta código de NexusZT.** Solo lee archivos generados por NexusZT (checkpoint notes, bundle directories, witness keys).
- Es un **verificador offline**: dado un directorio de bundle y opcionalmente un directorio de claves de testigos, decide si la nota de checkpoint es válida según las reglas D2/C2SP.
- **Falla cerrado (fail-closed):** ante cualquier ambiguedad, firma inválida, quórum insuficiente, split-view detectado o formato desconocido, devuelve error y no emite veredicto de éxito.

El cliente es consumido por otro agente externo que ejecutará el desarrollo a partir de esta especificación. Todo el código debe ser en Go puro, sin dependencias de NexusZT, con dependencias externas mínimas y justificadas.

---

## 2. Formato del checkpoint note D2

Una nota de checkpoint D2 es un archivo de texto (UTF-8, sin BOM) con la siguiente estructura:

```
nexus-zt.log/ac3812bccc43a391bb65053a897dcb5a1234567890abcdef1234567890abcdef
5
aGVsbG8gd29ybGQ=

— nexus-zt.log/ac3812bccc43a391bb65053a897dcb5a1234567890abcdef1234567890abcdef <base64(68 bytes)>
— w-a <base64(64 bytes)>
— w-b <base64(64 bytes)>
```

### 2.1 Cuerpo canónico (líneas 1-3)

Las tres primeras líneas forman el **cuerpo canónico** que se firma y que un verificador offline debe recomputar exactamente:

| Línea | Campo | Formato | Reglas de validación |
|-------|-------|---------|---------------------|
| 1 | `origin` | `nexus-zt.log/<hex64>` | Debe empezar por el prefijo `nexus-zt.log/` seguido de exactamente 64 caracteres hexadecimales minúsculos (`[0-9a-f]`). |
| 2 | `tree_size` | decimal u64 | Sin ceros iniciales (salvo el valor `0` representado como `"0"`). Solo dígitos ASCII. |
| 3 | `root_b64` | base64 RFC 4648 con padding `=` | 32 bytes decodificados (256 bits). Debe coincidir con el `root.bin` del bundle. |

El cuerpo canónico termina con un salto de línea después de `root_b64`. Es decir, los bytes exactos que firma un testigo son:

```
<origin>\n<tree_size>\n<root_b64>\n
```

### 2.2 Separador (línea 4)

Una línea **en blanco** (vacía, solo `\n` o `\r\n` normalizado) separa el cuerpo canónico de las líneas de firma. Es obligatoria cuando hay al menos una línea de firma.

### 2.3 Líneas de firma (a partir de la línea 5)

Cada línea de firma tiene el formato:

```
— <witness_id> <base64_payload>
```

Donde:

- `—` es el carácter **em-dash U+2014** (no guion medio `-`, no guion bajo `_`).
- Seguido de un espacio ASCII `0x20`.
- `<witness_id>`: identificador del testigo o del log. No puede estar vacío ni contener espacios en blanco.
- Un espacio ASCII `0x20`.
- `<base64_payload>`: payload codificado en base64 RFC 4648 con padding.

El payload se decodifica y se clasifica por longitud:

| Longitud del payload (bytes) | Tipo | Significado | Estructura interna | Verificación criptográfica offline |
|------------------------------|------|-------------|---------------------|------------------------------------|
| 68 | `0x01` Log signature | Firma del log | `key_id[0:4] || signature[4:68]` | **No** — clave checkpoint per-log no distribuida como witness key. Solo se valida que `witness_id == origin`. |
| 64 | `0x04` Ed25519 cosignature | Cosignatura testigo | `signature[0:64]` (puro Ed25519) | **Sí** — se verifica con `crypto/ed25519` de stdlib Go sobre el cuerpo canónico, usando la clave pública del testigo leída de `witness-keys/<witness_id>.hex`. |
| 114 | `0x06` ML-DSA-44 cosignature | Cosignatura ML-DSA-44 | `key_id[0:4] || timestamp[4:12] || signature[12:114]` | **No** — solo se cuenta su presencia. No se verifica criptográficamente offline en esta versión. |
| Otro | — | Inválido | — | Falla la verificación de esa línea. |

**Reglas adicionales de líneas de firma:**

- No puede haber líneas en blanco dentro de la sección de firmas.
- Cada línea de firma D2 debe empezar exactamente por `— ` (em-dash + espacio).
- El formato legacy (`-- <name> <base64(64)>`) es reconocible pero **no es D2**; si el origen es `nexus-zt.tlog/v1/...`, aplicar reglas legacy (ver sección 2.5).

### 2.4 key_id

El identificador de clave se deriva como:

```
key_id = SHA-256(name || 0x0A || type || public_key)[0:4]
```

Donde:

- `name`: string ASCII del identificador (witness_id o origin).
- `0x0A`: byte literal newline (separador).
- `type`: byte del tipo de firma (`0x01`, `0x04`, o `0x06`).
- `public_key`: bytes de la clave pública (32 bytes para Ed25519; para ML-DSA-44, 114 bytes de firma incluyen su propio key_id embebido, ver tabla anterior).
- Resultado: exactamente 4 bytes, representados como 8 caracteres hexadecimales minúsculos cuando se imprime.

### 2.5 Formato legacy (nexus-zt.tlog/v1/)

El cliente debe reconocer el origen legacy `nexus-zt.tlog/v1/<log_id>` para poder **rechazarlo como no D2**:

- El origen legacy se acepta sintácticamente pero **no es WITNESSED** (no aplica quórum D2).
- Las líneas de firma legacy usan el prefijo `-- ` (guion guion espacio) y un payload de exactamente 64 bytes (firma Ed25519 sin key_id embebido).
- No hay separador en blanco en notas legacy.
- Si el cliente recibe una nota legacy, debe devolver un error claro del tipo `LegacyNotWitnessed` o similar, indicando que no puede aplicar verificación D2/C2SP.

---

## 3. Quórum y contribución de cada tipo de firma

### 3.1 Contribución al quórum 2-of-3

| Tipo de firma | Cuenta hacia `cosignatures >= 2` | Cuenta hacia `verified >= 2` | Verificación criptográfica offline |
|---------------|----------------------------------|------------------------------|------------------------------------|
| `0x01` Log signature | Sí (presencia) | **No** | No |
| `0x04` Ed25519 cosignature | Sí (presencia) | Sí (si verifica con clave pública) | Sí |
| `0x06` ML-DSA-44 cosignature | Sí (presencia) | **No** | No |

### 3.2 Reglas de quórum

Una nota D2 es válida solo si se cumplen **ambas** condiciones:

1. Al menos **2 cosignaturas distintas** de testigos están presentes (`cosignatures >= 2`).
2. De las cosignaturas Ed25519 (tipo 0x04) para las que se disponga de clave pública en `witness-keys/<witness_id>.hex`, al menos **2 deben verificar criptográficamente** contra el cuerpo canónico (`verified >= 2`).

**Ejemplos:**

- 2 testigos firman con Ed25519, ambos tienen claves en `witness-keys/` y ambos verifican → `cosignatures=2`, `verified=2` → **OK**.
- 3 testigos firman con Ed25519, 2 tienen claves y verifican, 1 no tiene clave → `cosignatures=3`, `verified=2` → **OK**.
- 2 testigos firman, 1 con Ed25519 verifica, 1 con ML-DSA-44 → `cosignatures=2`, `verified=1` → **FAIL** (quórum insuficiente verificado).
- 2 testigos firman con Log signature (0x01), sin claves Ed25519 → `cosignatures=2`, `verified=0` → **FAIL** (no se alcanzó verified >= 2).
- 1 testigo firma con Ed25519, 1 con ML-DSA-44 → `cosignatures=2`, `verified=1` → **FAIL**.

### 3.3 Distintos operadores

Las 2-of-3 cosignaturas verificadas deben provenir de **witness_id distintos**. Dos cosignaturas con el mismo `witness_id` cuentan como una sola para efectos de quórum.

### 3.4 Split-view detection (falla cerrado)

Split-view ocurre cuando dos o más testigos firman cuerpos canónicos **distintos** para el mismo origen y tree_size. El cliente debe:

- Reconstruir el cuerpo canónico de cada línea de firma D2 (tipo 0x04) y comprobar que todos coincidan con el cuerpo canónico declarado en las líneas 1-3 de la nota.
- Si alguna cosignatura Ed25519 verifica contra un cuerpo canónico diferente al declarado, detectar split-view y **fallar cerrado** con error explícito.
- Si se detectan dos roots distintos para el mismo origen y tree_size en notas diferentes, reportar split-view entre notas.

---

## 4. checkpoint.json — Especificación exacta

El archivo `checkpoint.json` dentro del bundle debe tener la siguiente estructura:

```json
{
  "root": "2f1774895bcfee5766824504c1125ceb82ac73716279bb9c97c6778e40e91b23",
  "tree_size": 4,
  "leaf_index": 3
}
```

| Campo | Tipo | Reglas |
|-------|------|--------|
| `root` | string (64 hex minúsculos) | 32 bytes del checkpoint root en hexadecimal. Sin prefijo `0x`. |
| `tree_size` | integer | Número entero ≥ 0. Cantidad de hojas en el árbol Merkle. |
| `leaf_index` | integer | Número entero ≥ 0. Índice de la hoja de este recibo en el árbol. |

**Validaciones:**

- `root` debe tener exactamente 64 caracteres hexadecimales minúsculos (`[0-9a-f]`).
- `tree_size` debe ser un número JSON válido, no un string.
- `leaf_index` debe ser un número JSON válido, no un string.
- `leaf_index` debe ser menor que `tree_size`.

---

## 5. root.bin — Formato exacto

- **Tamaño:** exactamente 32 bytes binarios crudos.
- **Contenido:** el checkpoint root del árbol Merkle, en formato raw bytes (no hex, no base64).
- **Endianness:** no aplica (se lee como secuencia de bytes opaca).
- **Comparación:** los 32 bytes decodificados de `root_b64` en `checkpoint.note` deben coincidir byte a byte con el contenido de `root.bin`.

---

## 6. Algoritmo de verificación offline paso a paso

El cliente implementa el siguiente algoritmo determinista:

### Paso 1: Lectura del bundle

Leer desde el directorio de bundle (primer argumento):

- `checkpoint.json`: debe contener `"root"`, `"tree_size"`, `"leaf_index"`.
- `root.bin`: 32 bytes, el checkpoint root.
- `checkpoint.note`: opcional. Si existe, se procesa según D2.
- `witness-keys/`: directorio opcional con archivos `<witness_id>.hex` (64 caracteres hex = 32 bytes clave pública Ed25519).

### Paso 2: Validación del cuerpo canónico

1. Leer `checkpoint.note` como texto UTF-8.
2. **Normalizar line endings:** convertir `\r\n` a `\n` antes de cualquier parseo (ver sección 7).
3. Dividir en líneas por `\n`. Eliminar el último elemento vacío si la nota termina en `\n`.
4. Validar que haya al menos 3 líneas.
5. Línea 1 (`origin`): validar prefijo `nexus-zt.log/` + 64 hex minúsculos.
6. Línea 2 (`tree_size`): validar decimal u64 canónico.
7. Línea 3 (`root_b64`): decodificar base64, validar 32 bytes.
8. Comparar `root_b64` decodificado con el contenido de `root.bin` (byte a byte).
9. Comparar `tree_size` con el valor de `checkpoint.json`.
10. Construir el cuerpo canónico: `<origin>\n<tree_size>\n<root_b64>\n`.

### Paso 3: Detección de formato legacy

Si `origin` empieza por `nexus-zt.tlog/v1/`:
- Devolver error `FAIL: legacy origin nexus-zt.tlog/v1/... is not witnessed (D2 not applicable)`.
- Salir con código de salida 2.

### Paso 4: Procesamiento de firmas

Desde la línea 4 en adelante:

1. Línea 4 debe estar vacía (separador). Si no está vacía y hay líneas de firma, error `FAIL: a D2 note requires a blank line before the signature lines`.
2. Para cada línea siguiente:
   a. Validar que no esté vacía (no se permiten líneas en blanco dentro de la sección de firmas).
   b. Validar prefijo `— ` (em-dash U+2014 + espacio ASCII 0x20).
   c. Dividir en `witness_id` y `base64_payload` por el primer espacio.
   d. Validar que `witness_id` no esté vacío ni tenga espacios en blanco.
   e. Decodificar `base64_payload` (RFC 4648 con padding). Si falla, error `FAIL: signature payload of <witness_id> is not base64: <error>`.
   f. Clasificar por longitud del payload decodado:
      - **68 bytes (Log, tipo 0x01):** validar que `witness_id == origin`. Contar como `log_signature_present`. Incrementar `cosignatures`. No verificar criptográficamente.
      - **64 bytes (Ed25519 cosignature, tipo 0x04):** buscar `witness-keys/<witness_id>.hex`. Si existe, verificar con `crypto/ed25519` sobre el cuerpo canónico. Incrementar `cosignatures` y, si verifica, `verified`.
      - **114 bytes (ML-DSA-44, tipo 0x06):** contar presencia. Incrementar `cosignatures`. No verificar offline.
      - **Otro:** error de línea mal formada.
   g. Para tipo 0x04, verificar que no sea duplicado de un `witness_id` ya contado.

### Paso 5: Veredicto final

| Condición | Veredicto | Exit code |
|-----------|-----------|-----------|
| `cosignatures >= 2` y `verified >= 2` y witness_ids distintos | `OK` — nota válida, quórum alcanzado | 0 |
| `cosignatures >= 2` y `verified == 0` y no hay witness-keys disponibles | `WARNING` — N cosignatures presentes, ninguna verificada | 0 |
| `cosignatures >= 2` y `1 <= verified < 2` | `FAIL` — quórum insuficiente verificado | 1 |
| `cosignatures < 2` | `FAIL` — necesita al menos 2 cosignaturas | 1 |
| Nota sin firmas (solo cuerpo canónico) | `FAIL` — necesita al menos 2 cosignaturas | 1 |
| Cualquier error de formato | `FAIL` — malformed note | 1 |
| Formato legacy detectado | `FAIL` — LegacyNotWitnessed | 2 |
| Tampering de root | `FAIL` — root mismatch | 1 |

### Paso 6: Detección de tampering (root inválido)

Si `root_b64` de la nota no coincide byte a byte con `root.bin`, fallar con error explícito mencionando el desajuste de root.

---

## 7. Manejo de CRLF vs LF (Windows)

El cliente Go debe manejar line endings de forma robusta:

- **Acepta ambos:** `\n` (Unix) y `\r\n` (Windows).
- **Normalización:** antes de cualquier parseo, convertir todas las ocurrencias de `\r\n` a `\n` y eliminar cualquier `\r` suelto.
- **Justificación:** el AGENTS.md de NexusZT advierte que con `core.autocrlf=true` en Windows el checkout es CRLF, lo que puede causar fallos silenciosos en parsers que asumen `\n` exclusivamente.
- **Aplicación:** esta normalización aplica tanto al archivo `checkpoint.note` como a los archivos de claves en `witness-keys/*.hex`.

---

## 8. Especificaciones criptográficas

### 8.1 Ed25519

- Clave pública: 32 bytes, almacenada en `witness-keys/<witness_id>.hex` como 64 caracteres hexadecimales minúsculos.
- Verificación nativa: usar `crypto/ed25519.Verify(publicKey, message, signature)` de la stdlib de Go.
- Mensaje a verificar: el cuerpo canónico `<origin>\n<tree_size>\n<root_b64>\n`.
- Firma: 64 bytes (Ed25519 sobre el cuerpo canónico).
- Alternativa con openssl: ver sección 9.

### 8.2 ML-DSA-44 (tipo 0x06)

- Payload: 114 bytes = `key_id[4] ‖ timestamp[8] ‖ signature[102]`.
- El cliente **no verifica** ML-DSA-44 offline en esta versión (requiere librería criptográfica ML-DSA no incluida por defecto).
- El cliente solo cuenta la presencia de cosignaturas ML-DSA-44 para efectos de `cosignatures`, pero no las incluye en el conteo `verified` de quórum Ed25519.

### 8.3 key_id derivación

```
input = name || byte(0x0A) || byte(type) || public_key
key_id = SHA-256(input)[0:4]
```

- `name`: bytes ASCII del `witness_id` o `origin`.
- `type`: `0x01` (log), `0x04` (Ed25519 cosignature), `0x06` (ML-DSA-44 cosignature).
- `public_key`: 32 bytes para Ed25519.

### 8.4 Base64

- RFC 4648 estándar con padding `=`.
- No se aceptan newline dentro del base64.
- Se rechazan paddings no canónicos.

---

## 9. Estructura del proyecto Go

El cliente Go debe organizarse como un módulo Go independiente:

```
ZeroTrust/
├── go.mod
├── go.sum
├── cmd/
│   └── verify-d2/
│       └── main.go          # punto de entrada CLI
├── internal/
│   ├── d2note/
│   │   ├── note.go          # parsing y representación de nota D2
│   │   ├── verify.go        # lógica de verificación y quórum
│   │   └── crypto.go        # helpers criptográficos (SHA-256, base64, key_id)
│   └── openssl/
│       └── ed25519.go       # invocación a openssl para verificación Ed25519 (opcional)
├── docs/
│   └── especificacion-cliente-verificador-go-d2-c2sp.md  # este documento
└── README.md
```

**Entrada CLI:**

```
verify-d2 <bundle-dir> [witness-keys-dir]
```

- `bundle-dir`: directorio que contiene `checkpoint.json`, `root.bin`, `checkpoint.note` (opcional).
- `witness-keys-dir`: directorio opcional con `<witness_id>.hex`. Si se omite, las cosignaturas Ed25519 no pueden verificarse criptográficamente (solo warning).

**Salida:**

- Éxito: código de salida 0, mensaje `OK: checkpoint.note binds tree_size N and root <hex> (V cosignatures verified offline)`.
- Advertencia: código de salida 0, mensaje `WARNING: witness-keys/ absent: N cosignatures present, none verified`.
- Fallo: código de salida != 0, mensaje `FAIL: <razón>`.

---

## 10. Código Go de ejemplo

### 10.1 Structs principales

```go
package d2note

type CheckpointNote struct {
    Origin         string
    TreeSize       uint64
    Root           []byte // 32 bytes
    CanonicalText  []byte // <origin>\n<tree_size>\n<root_b64>\n
    LogSignature   *LogSignature
    Cosignatures   []Cosignature
    IsLegacy       bool
}

type LogSignature struct {
    WitnessID string // debe ser igual a Origin
    KeyID     []byte // 4 bytes
    Signature []byte // 64 bytes
}

type Cosignature struct {
    WitnessID string
    Type      byte // 0x04 Ed25519, 0x06 ML-DSA-44
    KeyID     []byte // 4 bytes (para 0x04 y 0x06)
    Timestamp []byte // 8 bytes big-endian (solo 0x06)
    Signature []byte // 64 bytes (0x04) o 102 bytes (0x06)
    Payload   []byte // payload completo decodado
    Verified  bool   // solo para 0x04
}
```

### 10.2 Firmas de funciones públicas del paquete `internal/d2note`

```go
// ParseNotaD2 parsea el texto completo de una nota D2 y devuelve la estructura.
// Devuelve error si el formato es inválido.
func ParseNotaD2(text string) (*CheckpointNote, error)

// ValidarCuerpoCanonico valida las 3 primeras líneas (origin, tree_size, root_b64).
func ValidarCuerpoCanonico(lines []string) (*CheckpointNote, error)

// ProcesarFirmas procesa las líneas de firma a partir de la línea 4.
func ProcesarFirmas(note *CheckpointNote, lines []string, witnessKeys map[string][]byte) error

// VerificarQuorum aplica las reglas de quórum 2-of-3 y devuelve el veredicto.
func VerificarQuorum(note *CheckpointNote) (veredicto string, exitCode int, err error)

// DerivarKeyID computa key_id = SHA-256(name || 0x0A || type || public_key)[0:4].
func DerivarKeyID(name string, typ byte, publicKey []byte) []byte
```

### 10.3 Ejemplo de verificación Ed25519 con stdlib de Go

```go
package d2note

import (
    "crypto/ed25519"
    "encoding/hex"
    "fmt"
)

func VerificarEd25519(witnessID string, signature []byte, canonicalText []byte, witnessKeys map[string][]byte) (bool, error) {
    keyHex, ok := witnessKeys[witnessID]
    if !ok {
        return false, nil // no hay clave para este testigo
    }

    keyBytes, err := hex.DecodeString(string(keyHex))
    if err != nil {
        return false, fmt.Errorf("clave invalida para %s: %w", witnessID, err)
    }
    if len(keyBytes) != 32 {
        return false, fmt.Errorf("clave de %s no tiene 32 bytes", witnessID)
    }

    publicKey := ed25519.PublicKey(keyBytes)
    return ed25519.Verify(publicKey, canonicalText, signature), nil
}
```

---

## 11. Comandos openssl exactos

Para convertir una clave pública Ed25519 de hex a PEM y verificar con openssl:

```bash
# 1. Crear el DER SubjectPublicKeyInfo para Ed25519
# Prefijo fijo: 30 2a 30 05 06 03 2b 65 70 03 21 00 seguido de 32 bytes de clave
printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > witness.der
printf '%s' "$(cat witness-keys/w-a.hex | tr -d '\r\n')" | xxd -r -p >> witness.der

# 2. Convertir DER a PEM
openssl pkey -pubin -inform DER -in witness.der -out witness.pem

# 3. Preparar el cuerpo canónico (3 líneas: origin, tree_size, root_b64)
head -n 3 checkpoint.note > note.body

# 4. Decodificar la cosignatura base64 a binario
printf '%s' "<base64_cosignature>" | openssl enc -d -base64 -A -out cosig.bin

# 5. Verificar la firma sobre el cuerpo canónico
openssl pkeyutl -verify -pubin -inkey witness.pem -rawin \
    -in note.body -sigfile cosig.bin
```

Si el comando 5 retorna `Signature Verified Successfully`, la cosignatura es válida.

---

## 12. Validación de witness-keys/*.hex

| Requisito | Descripción |
|-----------|-------------|
| Nombre del archivo | Debe coincidir exactamente con el `witness_id` de la línea de firma, con extensión `.hex` (ej: `witness-keys/w-a.hex`). |
| Contenido | 64 caracteres hexadecimales minúsculos (`[0-9a-f]`), que representan 32 bytes de clave pública Ed25519. |
| Archivos extra | Cualquier archivo en `witness-keys/` que no coincida con ningún `witness_id` de las líneas de firma se **ignora**. No causa error. |
| Archivo faltante | Si una línea de firma Ed25519 referencia un `witness_id` que no tiene archivo correspondiente en `witness-keys/`, esa cosignatura no se verifica criptográficamente (solo cuenta como presencia). |

---

## 13. Nota sin firmas

Una nota con solo cuerpo canónico (3 líneas) y sin líneas de firma:

- Es **estructuralmente válida** (el cuerpo canónico se parsea correctamente).
- Pero **no alcanza quórum**: `cosignatures = 0 < 2`.
- Veredicto: `FAIL: checkpoint.note needs at least 2 witness cosignatures, found 0`.
- Exit code: 1.

---

## 14. Manejo de errores

Todos los errores deben ser descriptivos y precedidos por `FAIL:`. Ejemplos obligatorios:

- `FAIL: checkpoint.note has an invalid origin: '<origin>'`
- `FAIL: checkpoint.note tree_size N differs from checkpoint.json M`
- `FAIL: checkpoint.note root differs from root.bin`
- `FAIL: checkpoint.note requires a blank line before the signature lines`
- `FAIL: invalid D2 signature line '<line>'`
- `FAIL: signature payload of <witness_id> is not base64: <error>`
- `FAIL: cosignature of <witness_id> is not 64 bytes`
- `FAIL: cosignature of <witness_id> does not verify over the checkpoint note`
- `FAIL: checkpoint.note needs at least 2 witness cosignatures, found N`
- `FAIL: at least 2 witness cosignatures must verify with witness-keys, verified N`
- `FAIL: legacy origin nexus-zt.tlog/v1/... is not witnessed (D2 not applicable)`
- `FAIL: checkpoint.note is truncated`
- `FAIL: witness-keys/<witness_id>.hex is not 32 bytes of hex`
- `FAIL: witness-keys/<witness_id>.hex is not an Ed25519 public key`

---

## 15. Casos de prueba obligatorios

| ID | Descripción | Entrada | Resultado esperado |
|----|-------------|---------|-------------------|
| T1 | Nota D2 válida con 2-of-3 testigos verificados | checkpoint.note con 2 cosignaturas Ed25519 válidas + witness-keys | Exit 0, `OK` |
| T2 | Nota D2 con 3 cosignaturas, solo 2 claves disponibles | 3 cosignaturas, 2 claves en witness-keys, ambas verifican | Exit 0, `OK` |
| T3 | Nota D2 con quórum insuficiente (1 verificada) | 2 cosignaturas, solo 1 verifica | Exit != 0, `FAIL` |
| T4 | Nota D2 sin witness-keys | 2 cosignaturas, sin directorio witness-keys | Exit 0, `WARNING` |
| T5 | Nota con root tamperizado | root_b64 modificado en la nota | Exit != 0, `FAIL` (root mismatch) |
| T6 | Nota con origen legacy `nexus-zt.tlog/v1/` | Origen legacy con firmas `-- ` | Exit != 0, `FAIL` (LegacyNotWitnessed) |
| T7 | Nota sin separador en blanco | Cuerpo + firmas sin línea en blanco | Exit != 0, `FAIL` |
| T8 | Línea de firma con prefijo incorrecto `-- ` en D2 | Línea `-- w-a <b64>` en nota D2 | Exit != 0, `FAIL` |
| T9 | Split-view: dos roots distintos mismo origen | Dos notas con mismo origen, distinto root | Detectar y fallar |
| T10 | Duplicado de witness_id | Dos líneas con mismo witness_id | Contar como una sola para quórum |
| T11 | Nota sin firmas | Solo cuerpo canónico, 0 líneas de firma | Exit != 0, `FAIL` |
| T12 | CRLF en checkpoint.note | Líneas terminadas en `\r\n` | Parsear correctamente, normalizar a `\n` |
| T13 | ML-DSA-44 + Ed25519, solo 1 Ed25519 verifica | 1 cosig ML-DSA-44 + 1 cosig Ed25519 verificada | Exit != 0, `FAIL` (verified=1) |

---

## 16. Criterios de aceptación para el desarrollador externo

1. El módulo Go compila con `go build ./...` sin errores.
2. `go vet ./...` no reporta problemas.
3. Existen tests unitarios que cubren T1-T13.
4. El CLI acepta `<bundle-dir>` y opcional `[witness-keys-dir]`.
5. Todas las salidas de error empiezan por `FAIL:` y son legibles.
6. El código no importa ningún paquete de NexusZT ni hace llamadas a binarios de NexusZT.
7. El manejo de UTF-8 respeta el em-dash U+2014 como único prefijo válido de líneas de firma D2.
8. El comportamiento por defecto ante ambigüedad es fallar cerrado.
9. La normalización de CRLF a LF se aplica antes de cualquier parseo.
10. Los payloads se clasifican estrictamente por longitud (68, 64, 114 bytes).

---

## 17. Referencias cruzadas con NexusZT (contexto informativo)

Este cliente verifica notas producidas por NexusZT. Para referencia, en NexusZT:

- El módulo puro D2 vive en `crates/nexus-verify/src/checkpoint_note.rs`.
- El adaptador gateway vive en `crates/nexus-gateway/src/anchor/checkpoint_note.rs`.
- El verificador de bundle offline es `scripts/anchor/verify-bundle.sh`.
- Las pruebas de integración están en `crates/nexus-gateway/tests/f5_trust_anchoring.rs`.

El desarrollador del cliente Go **no necesita** leer ni modificar esos archivos. Esta especificación es autónoma.

---

**Fin de la especificación.**
