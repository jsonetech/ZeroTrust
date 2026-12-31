# Especificación Técnica — Cliente Verificador Externo D2/C2SP en Go

**Repositorio:** `https://github.com/jsonetech/ZeroTrust`
**Ruta del documento:** `docs/especificacion-cliente-verificador-go-d2-c2sp.md`
**Lenguaje de implementación:** Go (módulo independiente de NexusZT)
**Estado:** Especificación completa implementada
**Versión:** 2.0 (incluye ML-DSA-44 FIPS 204 real, contrato CLI unificado `--note`/`--witness-keys`/`--json`, códigos de salida `0/2/3/4/10/17/18`, correcciones B1–B3, S1, S3 y fix de fail-open)

---

## 1. Alcance y propósito

Este documento especifica el cliente verificador externo escrito en Go. El cliente:

- **No depende de NexusZT** ni de ninguna de sus librerías Rust.
- **No ejecuta código de NexusZT.** Solo lee archivos generados por NexusZT (checkpoint notes, bundle directories, witness keys, políticas de confianza).
- Es un **verificador offline**: dado un directorio de bundle y opcionalmente un directorio de claves de testigos y/o un archivo de política, decide si la nota de checkpoint es válida según las reglas D2/C2SP.
- **Falla cerrado (fail-closed):** ante cualquier ambiguedad, firma inválida, quórum insuficiente, split-view detectado o formato desconocido, devuelve error y no emite veredicto de éxito.
- **No permite fail-open:** si se proporcionan claves de testigo pero ninguna verifica criptográficamente, el cliente falla con código de salida `17` (no emite WARNING).

El cliente es el verificador independiente del protocolo D2 (C2SP-compatible checkpoints) definido en NexusZT (BLUEPRINT v3.0, secciones 2 y 8). Implementa las garantías auditadas **G2–G5** de NexusZT reflectidas en el lado del cliente externo como **B1–B3, S1, S3 y fix de fail-open**.

---

## 2. Garantías implementadas (B1–B3, S1, S3, seguridad)

| ID | Garantía | Descripción |
|----|----------|-------------|
| **B1** | Firma del log obligatoria | Si la política declara un `LogVkey` para el `origin` de la nota, la nota **debe** contener una firma de log (tipo `0x01`) válida sobre el cuerpo canónico con la clave pública declarada. Falta => exit `18`; inválida => exit `10`. |
| **B2** | Quórum por operador distinto | Las cosignaturas verificadas se deduplican por `operator_id` (declarado en la política), no por `witness_id`. Se requieren al menos 2 operadores distintos para alcanzar quórum. |
| **B3** | Orígenes personalizados | Cualquier origen no-legacy declarado en la política se acepta (no solo `nexus-zt.log/...`). El match es exacto por string. |
| **S1** | Claves hex o base64 C2SP | Las claves públicas (`vkey` de testigos, `public_key` de logs) aceptan tanto hex como base64 C2SP (32 bytes Ed25519 o 1312 bytes ML-DSA-44 para testigos; 32 bytes Ed25519 para logs). |
| **S3** | Origen legacy parsea OK | El origen legacy `nexus-zt.tlog/v1/...` se acepta sintácticamente y se marca `IsLegacy = true`, pero **no es WITNESSED** (no aplica quórum D2). No es un error de parseo. |
| **Security** | Fail-open fix | Si `cosignatures >= 2 && verified == 0` y se proporcionaron claves, el cliente falla con exit `17` (antes era WARNING exit `0`). |

---

## 3. Formato del checkpoint note D2

Una nota de checkpoint D2 es un archivo de texto UTF-8 (sin BOM) con la siguiente estructura:

```
nexus-zt.log/<64-hex-minusculas>
<tree_size decimal>
<root_b64 RFC4648>

— <witness_id> <base64_payload_68_bytes>
— <witness_id> <base64_payload_64_bytes>
— <witness_id> <base64_payload_2432_bytes>
```

### 3.1 Cuerpo canónico (líneas 1–3)

Las tres primeras líneas forman el **cuerpo canónico** que se firma y que un verificador offline debe recomputar exactamente:

| Línea | Campo | Formato | Reglas de validación |
|-------|-------|---------|---------------------|
| 1 | `origin` | `nexus-zt.log/<hex64>` u origen declarado en política | Prefijo `nexus-zt.log/` + exactamente 64 chars hex minúsculos `[0-9a-f]`, o cualquier origen no-legacy declarado en la política (`--policy`). |
| 2 | `tree_size` | decimal u64 canónico | Sin ceros iniciales (salvo el valor `0` representado como `"0"`). Solo dígitos ASCII. |
| 3 | `root_b64` | base64 RFC 4648 con padding `=` | 32 bytes decodificados (256 bits). Debe coincidir con el `root.bin` del bundle. |

El cuerpo canónico termina con un salto de línea después de `root_b64`. Es decir, los bytes exactos que firma un testigo son:

```
<origin>\n<tree_size>\n<root_b64>\n
```

### 3.2 Separador (línea 4)

Una línea **en blanco** (vacía, solo `\n` o `\r\n` normalizado) separa el cuerpo canónico de las líneas de firma. Es obligatoria cuando hay al menos una línea de firma.

### 3.3 Líneas de firma (a partir de la línea 5)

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
| 68 | `0x01` Log signature | Firma del log | `key_id[0:4] || signature[4:68]` | **Sí** — con `LogVkey` de la política (garantía B1). |
| 64 | `0x04` Ed25519 cosignature | Cosignatura testigo | `signature[0:64]` (puro Ed25519) | **Sí** — con `crypto/ed25519` de stdlib Go sobre el cuerpo canónico. |
| 2432 | `0x06` ML-DSA-44 cosignature | Cosignatura ML-DSA-44 (FIPS 204) | `key_id[0:4] || timestamp[4:12] || signature[12:2432]` | **Sí** — con `crypto/mldsa` (Go 1.27+) o librería FIPS 204 equivalente sobre el cuerpo canónico (`public_key` 1312 bytes, `signature` 2420 bytes). |
| Otro | — | Inválido | — | Falla la verificación de esa línea. |

**Reglas adicionales de líneas de firma:**

- No puede haber líneas en blanco dentro de la sección de firmas.
- Cada línea de firma D2 debe empezar exactamente por `— ` (em-dash + espacio).
- El formato legacy (`-- <name> <base64(64)>`) es reconocible pero **no es D2**; si el origen es `nexus-zt.tlog/v1/...`, aplicar reglas legacy (ver sección 3.5).

### 3.4 key_id

El identificador de clave se deriva como:

```
key_id = SHA-256(name || 0x0A || type || public_key)[0:4]
```

Donde:

- `name`: string ASCII del identificador (witness_id o origin).
- `0x0A`: byte literal newline (separador).
- `type`: byte del tipo de firma (`0x01`, `0x04`, o `0x06`).
- `public_key`: bytes de la clave pública (32 bytes para Ed25519, 1312 bytes para ML-DSA-44; en la firma de log `0x01`, Go y los demás clientes derivan el `key_id` usando los bytes UTF-8 de `origin`).
- Resultado: exactamente 4 bytes, representados como 8 caracteres hexadecimales minúsculos cuando se imprime.

### 3.5 Formato legacy (nexus-zt.tlog/v1/)

El cliente debe reconocer el origen legacy `nexus-zt.tlog/v1/<log_id>` para poder **rechazarlo como no D2**:

- El origen legacy se acepta sintácticamente pero **no es WITNESSED** (no aplica quórum D2).
- Las líneas de firma legacy usan el prefijo `-- ` (guion guion espacio) y un payload de exactamente 64 bytes (firma Ed25519 sin key_id embebido).
- No hay separador en blanco en notas legacy.
- Si el cliente recibe una nota legacy, debe devolver un error claro del tipo `LegacyNotWitnessed` o similar, indicando que no puede aplicar verificación D2/C2SP.

---

## 4. Quórum y contribución de cada tipo de firma

### 4.1 Contribución al quórum 2-of-3

| Tipo de firma | Cuenta hacia `cosignatures >= 2` | Cuenta hacia `verified >= 2` | Verificación criptográfica offline |
|---------------|----------------------------------|------------------------------|------------------------------------|
| `0x01` Log signature | Sí (presencia) | **Sí** (con LogVkey de política) | Sí (B1) |
| `0x04` Ed25519 cosignature | Sí (presencia) | Sí (si verifica con clave pública) | Sí |
| `0x06` ML-DSA-44 cosignature | Sí (presencia) | **Sí** (si verifica con clave pública de 1312 bytes) | Sí (FIPS 204) |

### 4.2 Reglas de quórum

Una nota D2 es válida solo si se cumplen **todas** las condiciones:

1. Al menos **2 cosignaturas distintas** de testigos están presentes (`cosignatures >= 2`).
2. De las cosignaturas Ed25519 (tipo `0x04`) para las que se disponga de clave pública (vía `witness-keys/` o `--policy`), al menos **2 deben verificar criptográficamente** contra el cuerpo canónico (`verified >= 2`).
3. Las 2 cosignaturas verificadas deben provenir de **operadores distintos** (garantía B2): si dos `witness_id` diferentes pertenecen al mismo `operator_id`, cuentan como uno solo para efectos de quórum.
4. Si la política declara un `LogVkey` para el `origin` de la nota, la firma del log debe estar presente y verificar (garantía B1).

### 4.3 Ejemplos

| Escenario | cosignatures | verified | Operadores distintos | LogVkey política | Log sig verificada | Veredicto | Exit code |
|-----------|-------------|----------|----------------------|------------------|-------------------|-----------|-----------|
| 2 testigos Ed25519, ambos verifican, 2 operadores | 2 | 2 | 2 | No | N/A | OK | 0 |
| 3 testigos, 2 claves verifican, 3 operadores | 3 | 2 | 3 | No | N/A | OK | 0 |
| 2 testigos, 1 verifica, 1 ML-DSA-44 sin clave/inválida | 2 | 1 | 2 | No | N/A | FAIL | 17 |
| 2 testigos con Log signature, sin claves Ed25519 | 2 | 0 | 1 | No | N/A | FAIL | 17 |
| 2 testigos, mismo operador, ambos verifican | 2 | 2 | 1 | No | N/A | FAIL | 17 |
| 2 testigos, claves provistas, ninguna verifica | 2 | 0 | 2 | No | N/A | FAIL (fail-open fixed) | 17 |
| Política con LogVkey, nota sin firma de log | 2 | 2 | 2 | Sí | No | FAIL | 18 |
| Política con LogVkey, nota con firma de log inválida | 2 | 2 | 2 | Sí | No | FAIL | 10 |

### 4.4 Fix de fail-open (seguridad)

Antes de la corrección, `cosignatures >= 2 && verified == 0` con claves provistas devolvía `WARNING` (exit `0`). Ahora devuelve **FAIL** (exit `17`), porque no se puede distinguir "no hay claves" de "claves presentes pero ninguna verifica".

### 4.5 Split-view detection (falla cerrado)

Split-view ocurre cuando dos o más testigos firman cuerpos canónicos **distintos** para el mismo origen y tree_size. El cliente debe:

- Reconstruir el cuerpo canónico de cada línea de firma D2 (tipo 0x04) y comprobar que todos coincidan con el cuerpo canónico declarado en las líneas 1-3 de la nota.
- Si alguna cosignatura Ed25519 verifica contra un cuerpo canónico diferente al declarado, detectar split-view y **fallar cerrado** con error explícito.

---

## 5. checkpoint.json — Especificación exacta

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

## 6. root.bin — Formato exacto

- **Tamaño:** exactamente 32 bytes binarios crudos.
- **Contenido:** el checkpoint root del árbol Merkle, en formato raw bytes (no hex, no base64).
- **Endianness:** no aplica (se lee como secuencia de bytes opaca).
- **Comparación:** los 32 bytes decodificados de `root_b64` en `checkpoint.note` deben coincidir byte a byte con el contenido de `root.bin`.

---

## 7. Formato de política de confianza (`--policy`)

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
| `logs[].origin` | string | Origen del log (exacto match con `note.Origin`). Puede ser cualquier string no-legacy (garantía B3). |
| `logs[].key_id` | string | 8 chars hex (4 bytes) del `key_id` del log. |
| `logs[].public_key` | string | 32 bytes Ed25519 en hex (64 chars) o base64 C2SP (44 chars) (garantía S1). |
| `witnesses[].name` | string | `witness_id` usado en las líneas de firma. |
| `witnesses[].operator` | string | Identificador del operador para dedupe de quórum (garantía B2). |
| `witnesses[].vkey` | string | 32 bytes Ed25519 en hex o base64 C2SP (garantía S1). |

**Métodos de acceso de `Policy`:**

- `LogVkeyForOrigin(origin string) *LogVkey`: busca la clave de log declarada para el origen dado (B1).
- `OperatorForWitness(wid string) string`: devuelve el operador de un `witness_id` (B2).
- `WitnessPublicKey(wid string) []byte`: devuelve la clave pública de un `witness_id`.

---

## 8. Algoritmo de verificación offline paso a paso

El cliente implementa el siguiente algoritmo determinista:

### Paso 1: Lectura del bundle

Leer desde el directorio de bundle (primer argumento):

- `checkpoint.json`: debe contener `"root"`, `"tree_size"`, `"leaf_index"`.
- `root.bin`: 32 bytes, el checkpoint root.
- `checkpoint.note`: opcional. Si existe, se procesa según D2.
- `witness-keys/`: directorio opcional con archivos `<witness_id>.hex` (64 caracteres hex = 32 bytes clave pública Ed25519).

### Paso 2: Validación del cuerpo canónico

1. Leer `checkpoint.note` como texto UTF-8.
2. **Normalizar line endings:** convertir `\r\n` a `\n` antes de cualquier parseo.
3. Dividir en líneas por `\n`. Eliminar el último elemento vacío si la nota termina en `\n`.
4. Validar que haya al menos 3 líneas.
5. Línea 1 (`origin`): validar prefijo `nexus-zt.log/` + 64 hex minúsculos, O origen declarado en política (B3).
6. Línea 2 (`tree_size`): validar decimal u64 canónico.
7. Línea 3 (`root_b64`): decodificar base64, validar 32 bytes.
8. Comparar `root_b64` decodificado con el contenido de `root.bin` (byte a byte).
9. Comparar `tree_size` con el valor de `checkpoint.json`.
10. Construir el cuerpo canónico: `<origin>\n<tree_size>\n<root_b64>\n`.

### Paso 3: Detección de formato legacy

Si `origin` empieza por `nexus-zt.tlog/v1/`:
- Marcar `IsLegacy = true` (S3: no es error de parseo).
- No aplicar quórum D2.
- Si se intenta verificar con políticas D2, devolver error `LegacyNotWitnessed`.

### Paso 4: Procesamiento de firmas

Desde la línea 4 en adelante:

1. Línea 4 debe estar vacía (separador). Si no está vacía y hay líneas de firma, error.
2. Para cada línea siguiente:
   a. Validar que no esté vacía (no se permiten líneas en blanco dentro de la sección de firmas).
   b. Validar prefijo `— ` (em-dash U+2014 + espacio ASCII 0x20).
   c. Dividir en `witness_id` y `base64_payload` por el primer espacio.
   d. Validar que `witness_id` no esté vacío ni tenga espacios en blanco.
   e. Decodificar `base64_payload` (RFC 4648 con padding). Si falla, error.
   f. Clasificar por longitud del payload decodado:
      - **68 bytes (Log, tipo 0x01):** validar que `witness_id == origin`. Si hay `LogVkey` en política para este origen, verificar Ed25519 sobre `note.CanonicalText` con `LogVkey.PublicKey` (B1). Contar como `log_signature_present`. Incrementar `cosignatures`.
      - **76 bytes (Ed25519 cosignature, tipo 0x04):** extraer `key_id[0:4]`, `timestamp[4:12]` y `signature[12:76]` (64 B). Buscar clave pública de `witness_id` (vía `witness-keys/` o política) y verificar con `crypto/ed25519` sobre `cosignature/v1\ntime <ts>\n` + `note.CanonicalText`. Incrementar `cosignatures` y, si verifica, `verified`. (Payloads crudos de 64 B se rechazan con exit `4`.)
      - **2432 bytes (ML-DSA-44, tipo 0x06):** extraer `key_id[0:4]`, `timestamp[4:12]` y `signature[12:2432]` (2420 bytes). Si hay clave pública de 1312 bytes para `witness_id`, verificar ML-DSA-44 (FIPS 204) sobre `note.CanonicalText`. Incrementar `cosignatures` y, si verifica, `verified`.
      - **Otro:** error de línea mal formada.
   g. Para tipo 0x04 y 0x06, registrar el `operator_id` de la política para dedupe de quórum (B2).

### Paso 5: Veredicto final

| Condición | Veredicto | Exit code |
|-----------|-----------|-----------|
| `cosignatures >= 2` y `verified >= 2` y operadores distintos >= 2 | `OK` — nota válida, quórum alcanzado | 0 |
| `cosignatures >= 2` y `verified == 0` y no hay claves disponibles | `FAIL` (o `UNVERIFIED` con `--allow-unverified`) — contrato estricto A3 | 17 |
| `cosignatures >= 2` y `verified == 0` y hay claves disponibles | `FAIL` — claves provistas pero ninguna verifica (fail-open fix) | 17 |
| `cosignatures >= 2` y `1 <= verified < 2` | `FAIL` — quórum insuficiente verificado | 17 |
| `cosignatures < 2` | `FAIL` — necesita al menos 2 cosignaturas | 17 |
| Nota sin firmas (solo cuerpo canónico) | `FAIL` — necesita al menos 2 cosignaturas | 17 |
| LogVkey en política pero falta firma de log | `FAIL` — firma del log requerida | 18 |
| LogVkey en política pero firma de log inválida | `FAIL` — firma del log inválida | 10 |
| Cualquier error de formato | `FAIL` — malformed note | 4 |
| Formato legacy detectado | `FAIL` — LegacyNotWitnessed | 17 |
| Tampering de root o `tree_size` | `FAIL` — root/tree_size mismatch | 10 |
| Error de lectura de archivo/directorio | `FAIL` — not readable | 3 |
| Error de argumentos CLI | `FAIL` — usage | 2 |

### Paso 6: Detección de tampering (root inválido)

Si `root_b64` de la nota no coincide byte a byte con `root.bin`, fallar con error explícito mencionando el desajuste de root.

---

## 9. Manejo de CRLF vs LF (Windows)

El cliente Go debe manejar line endings de forma robusta:

- **Acepta ambos:** `\n` (Unix) y `\r\n` (Windows).
- **Normalización:** antes de cualquier parseo, convertir todas las ocurrencias de `\r\n` a `\n` y eliminar cualquier `\r` suelto.
- **Justificación:** en Windows con `core.autocrlf=true` el checkout es CRLF, lo que puede causar fallos silenciosos en parsers que asumen `\n` exclusivamente.
- **Aplicación:** esta normalización aplica tanto al archivo `checkpoint.note` como a los archivos de claves en `witness-keys/*.hex`.

---

## 10. Especificaciones criptográficas

### 10.1 Ed25519

- Clave pública: 32 bytes, almacenada en `witness-keys/<witness_id>.hex` como 64 caracteres hexadecimales minúsculos, o en `vkey` de la política (hex o base64 C2SP).
- Verificación nativa: usar `crypto/ed25519.Verify(publicKey, message, signature)` de la stdlib de Go.
- Mensaje a verificar: el cuerpo canónico `<origin>\n<tree_size>\n<root_b64>\n`.
- Payload: 76 bytes = `key_id[4] ‖ timestamp[8] ‖ signature[64]` (`0x04` cosignatura de testigo; 64 B crudo rechazado con exit `4`).

### 10.2 ML-DSA-44 (tipo 0x06)

- Clave pública: 1312 bytes (FIPS 204 ML-DSA-44), almacenada en hex (2624 chars) o base64 C2SP.
- Payload: 2432 bytes = `key_id[4] ‖ timestamp[8] ‖ signature[2420]`.
- Mensaje a verificar: el cuerpo canónico `<origin>\n<tree_size>\n<root_b64>\n`.
- Verificación nativa: en Go 1.27+ usar `crypto/mldsa` (`mldsa.NewPublicKey(mldsa.MLDSA44(), publicKey)` y `mldsa.Verify(pk, message, signature, nil)`). Otros clientes usan librerías FIPS 204 reales (`@noble/post-quantum`, BouncyCastle, `liboqs`, etc.).

### 10.3 key_id derivación

```
input = name || byte(0x0A) || byte(type) || public_key
key_id = SHA-256(input)[0:4]
```

- `name`: bytes ASCII del `witness_id` o `origin`.
- `type`: `0x01` (log), `0x04` (Ed25519 cosignature), `0x06` (ML-DSA-44 cosignature).
- `public_key`: 32 bytes para Ed25519.

### 10.4 Base64

- RFC 4648 estándar con padding `=`.
- No se aceptan newline dentro del base64.
- Se rechazan paddings no canónicos.

---

## 11. Estructura del proyecto Go

```
ZeroTrust/
├── go.mod                          # module github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp, go 1.27
├── go.sum
├── README.md                       # propósito, objetivo, uso y documentación completa
├── AGENTS.md                       # instrucciones para agentes de código
├── docs/
│   └── especificacion-cliente-verificador-go-d2-c2sp.md  # este documento
├── odd/
│   └── tasks/
│       └── cliente-verificador-go-d2-c2sp.md             # tareas ODD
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

**Entrada CLI unificada (Go, TypeScript, Python, C#, Java, C y Swift):**

```
verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json]
verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--json]
```

- `bundle-dir`: directorio que contiene `checkpoint.json`, `root.bin` y `checkpoint.note`.
- `--note <file>`: verifica una nota directamente sin requerir `checkpoint.json` ni `root.bin`.
- `witness-keys-dir` / `--witness-keys <dir>`: directorio opcional con `<witness_id>.hex` (Ed25519 32 B o ML-DSA-44 1312 B en hex o base64). Se fusiona con la política sin sobrescribir operadores ya declarados.
- `--policy <file>`: archivo de política JSON con `logs` y `witnesses`.
- `--json`: emite el veredicto estructurado `VerdictOutput` por stdout.
- También se acepta el subcomando opcional `verify` antes de los argumentos.

**Salida:**

- Éxito (`0`): `OK: checkpoint.note binds tree_size N and root <hex> (V cosignatures verified offline)`.
- Sin claves de confianza (`17`): `FAIL` (o `UNVERIFIED` con `--allow-unverified`).
- Fallo (`2`, `3`, `4`, `10`, `17`, `18`): `FAIL: <razón>` por stderr (o JSON en stdout con `--json`).

---

## 12. API pública del paquete `internal/d2note`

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
    Timestamp  []byte // 8 bytes big-endian (0x04 y 0x06)
    Signature  []byte // 64 bytes (0x04) o 2420 bytes (0x06, FIPS 204)
    Payload    []byte // payload completo decodado
    Verified   bool   // para 0x04 y 0x06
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
// policy es opcional; si es nil, se usa el modo legacy (sin política).
func ProcesarFirmas(note *CheckpointNote, lines []string, policy *Policy) error

// VerificarQuorum aplica las reglas de quórum 2-of-3 y devuelve el veredicto.
// policy puede ser nil (modo legacy). logSignatureVerified indica si la firma del
// log se verificó (B1). keysProvided indica si se proporcionaron claves (fix fail-open).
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

## 13. Comandos OpenSSL para verificación manual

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

## 14. Validación de witness-keys/*.hex

| Requisito | Descripción |
|-----------|-------------|
| Nombre del archivo | Debe coincidir exactamente con el `witness_id` de la línea de firma, con extensión `.hex` (ej: `witness-keys/w-a.hex`). |
| Contenido | 64 caracteres hexadecimales minúsculos (`[0-9a-f]`), que representan 32 bytes de clave pública Ed25519. |
| Archivos extra | Cualquier archivo en `witness-keys/` que no coincida con ningún `witness_id` de las líneas de firma se **ignora**. No causa error. |
| Archivo faltante | Si una línea de firma Ed25519 referencia un `witness_id` que no tiene archivo correspondiente en `witness-keys/`, esa cosignatura no se verifica criptográficamente (solo cuenta como presencia). |

---

## 15. Nota sin firmas

Una nota con solo cuerpo canónico (3 líneas) y sin líneas de firma:

- Es **estructuralmente válida** (el cuerpo canónico se parsea correctamente).
- Pero **no alcanza quórum**: `cosignatures = 0 < 2`.
- Veredicto: `FAIL: checkpoint.note needs at least 2 witness cosignatures, found 0`.
- Exit code: `17`.

---

## 16. Manejo de errores

Todos los errores deben ser descriptivos y precedidos por `FAIL:`. Ejemplos obligatorios:

- `FAIL: checkpoint.note has an invalid origin: '<origin>'`
- `FAIL: checkpoint.note tree_size N differs from checkpoint.json M`
- `FAIL: checkpoint.note root differs from root.bin`
- `FAIL: checkpoint.note requires a blank line before the signature lines`
- `FAIL: invalid D2 signature line '<line>'`
- `FAIL: signature payload of <witness_id> is not base64: <error>`
- `FAIL: at least 2 witness cosignatures must verify with witness-keys, verified N`
- `FAIL: checkpoint.note needs at least 2 witness cosignatures, found N`
- `FAIL: log checkpoint signature required but not verified` (B1)
- `FAIL: log checkpoint signature is invalid: <razón>` (B1)
- `FAIL: legacy origin nexus-zt.tlog/v1/... is not witnessed (D2 not applicable)` (S3)
- `FAIL: checkpoint.note is truncated`
- `FAIL: witness-keys/<witness_id>.hex is not 32 bytes of hex`
- `FAIL: witness-keys/<witness_id>.hex is not an Ed25519 public key`

---

## 17. Casos de prueba obligatorios

| ID | Descripción | Entrada | Resultado esperado |
|----|-------------|---------|-------------------|
| T1 | Nota D2 válida con 2-of-3 testigos verificados | checkpoint.note con 2 cosignaturas Ed25519 válidas + witness-keys | Exit 0, `OK` |
| T2 | Nota D2 con 3 cosignaturas, solo 2 claves disponibles | 3 cosignaturas, 2 claves en witness-keys, ambas verifican | Exit 0, `OK` |
| T3 | Nota D2 con quórum insuficiente (1 verificada) | 2 cosignaturas, solo 1 verifica | Exit != 0, `FAIL` |
| T4 | Nota D2 sin witness-keys | 2 cosignaturas, sin directorio witness-keys | Exit `17`, `FAIL` (o `UNVERIFIED` con `--allow-unverified`) |
| T5 | Nota con root tamperizado | root_b64 modificado en la nota | Exit != 0, `FAIL` (root mismatch) |
| T6 | Nota con origen legacy `nexus-zt.tlog/v1/` | Origen legacy con firmas `-- ` | Exit != 0, `FAIL` (LegacyNotWitnessed) |
| T7 | Nota sin separador en blanco | Cuerpo + firmas sin línea en blanco | Exit != 0, `FAIL` |
| T8 | Línea de firma con prefijo incorrecto `-- ` en D2 | Línea `-- w-a <b64>` en nota D2 | Exit != 0, `FAIL` |
| T9 | Split-view: dos roots distintos mismo origen | Dos notas con mismo origen, distinto root | Detectar y fallar |
| T10 | Duplicado de witness_id | Dos líneas con mismo witness_id | Contar como una sola para quórum |
| T11 | Nota sin firmas | Solo cuerpo canónico, 0 líneas de firma | Exit != 0, `FAIL` |
| T12 | CRLF en checkpoint.note | Líneas terminadas en `\r\n` | Parsear correctamente, normalizar a `\n` |
| T13 | ML-DSA-44 + Ed25519, solo 1 Ed25519 verifica | 1 cosig ML-DSA-44 + 1 cosig Ed25519 verificada | Exit != 0, `FAIL` (verified=1) |
| B1 | Firma de log requerida pero ausente | Política con LogVkey, nota sin firma de log | Exit `18`, `FAIL` |
| B1b | Firma de log inválida | Política con LogVkey, firma de log con bytes inválidos | Exit `10`, `FAIL` |
| B2 | Dos witnesses mismo operador | 2 witnesses, mismo operator_id, ambos verifican | Exit `17`, `FAIL` (1 operador distinto) |
| B3 | Origen personalizado aceptado | Origen `mi-empresa/log-1` sin `nexus-zt.log/` | Exit `0`, `OK` (si quórum válido) |
| S1 | Clave desde base64 C2SP | Clave pública en base64 C2SP (44 chars) | Decodifica correctamente a 32 bytes |
| Security | Fail-open con claves provistas | 2 cosignaturas, claves presentes, ninguna verifica | Exit `17`, `FAIL` |

---

## 18. Criterios de aceptación para el desarrollador externo

1. El módulo Go compila con `go build ./...` sin errores.
2. `go vet ./...` no reporta problemas.
3. `go fmt ./...` no modifica archivos (código ya formateado).
4. Existen tests unitarios que cubren T1-T13, B1, B1b, B2, B3, S1 y Security.
5. El CLI acepta `<bundle-dir>`, opcional `[witness-keys-dir]`, `--note <file>`, `--witness-keys <dir>`, `--policy <file>` y `--json`, con códigos de salida unificados (`0`, `2`, `3`, `4`, `10`, `17`, `18`).
6. Todas las salidas de error empiezan por `FAIL:` y son legibles.
7. El código no importa ningún paquete de NexusZT ni hace llamadas a binarios de NexusZT.
8. El manejo de UTF-8 respeta el em-dash U+2014 como único prefijo válido de líneas de firma D2.
9. El comportamiento por defecto ante ambigüedad es fallar cerrado (fail-closed).
10. La normalización de CRLF a LF se aplica antes de cualquier parseo.
11. Los payloads se clasifican estrictamente por longitud (68, 64, 2432 bytes).
12. La firma de log se verifica cuando la política declara un LogVkey (B1).
13. El quórum se cuenta por operadores distintos, no por witness_ids (B2).
14. Los orígenes no-legacy declarados en política se aceptan (B3).
15. Las claves públicas aceptan hex o base64 C2SP (S1).
16. El origen legacy parsea OK y se marca IsLegacy (S3).
17. El fail-open está corregido: claves provistas pero ninguna verifica => exit `17`.

---

## 19. Referencias cruzadas con NexusZT (contexto informativo)

Este cliente verifica notas producidas por NexusZT. Para referencia, en NexusZT:

- El módulo puro D2 vive en `crates/nexus-verify/src/checkpoint_note.rs`.
- El adaptador gateway vive en `crates/nexus-gateway/src/anchor/checkpoint_note.rs`.
- El verificador de bundle offline es `scripts/anchor/verify-bundle.sh`.
- Las pruebas de integración están en `crates/nexus-gateway/tests/f5_trust_anchoring.rs`.
- Las garantías G2–G5 de NexusZT se implementaron en commits `ad6fa7e` y `5e91eb3`.

El desarrollador del cliente Go **no necesita** leer ni modificar esos archivos. Esta especificación es autónoma.

---

**Fin de la especificación.**
