# NexusZT: especificación para descentralizar la confianza

Base: commit `d42dc52` · 25 de diciembre de 2026 · Lectura de código, sin ejecutar pruebas · Lo descrito como diseño es una propuesta

## 0. Modelo de confianza

Descentralizar la confianza es lograr que ninguna parte pueda engañar sola a un verificador que fija su propia política.

| Adversario | Intenta | Lo frena | Fase |
| --- | --- | --- | --- |
| Productor deshonesto | Fabricar un paquete completo con claves y sellos propios | Raíces de confianza elegidas por el verificador | D0 |
| Implementación ambigua | Que dos verificadores discrepen | Especificación y vectores | D1, D2 |
| Operador (tú) | Firmar en nombre del cliente | Clave del cliente | D3 |
| Operador (tú) | Reescribir o mostrar dos historiales | Testigos independientes | D4 |
| Operador (tú) | Omitir un registro | Secuencia del cliente y confirmaciones de terceros; solo en parte | D3 |
| Persona que registra | Mentir | Nada criptográfico | Fuera de alcance |

### Tres hechos que condicionan el plan

1. **`valid` no significa fiable.** En `nexus-verify`, un paquete es válido si ninguna comprobación falla. La firma se contrasta con la clave que viaja en el recibo, y el directorio de claves por defecto viaja en el paquete.
2. **El verificador en Rust no verifica la firma del sello de tiempo.** `tsa_check` compara la huella del token con la raíz del árbol. No valida la firma CMS ni la cadena de certificados, así que no aporta una fecha confiable.
3. **El protocolo estándar de testigos exige que el registro firme su punto de control.** La nota actual solo lleva cofirmas de testigos.

## D0. Verificación con confianza elegida por el verificador

Tamaño: M. Depende de: nada.

### Estado

Existen exportación de registros reales, firma Ed25519, prueba de inclusión, opción `--keys`, verificador WASM local y 38 vectores de conformidad.

### Diseño: niveles de veredicto

Sustituye un único «válido» por un nivel alcanzado.

| Nivel | Significa | Requiere |
| --- | --- | --- |
| `INVALID` | Algo no encaja | Cualquier comprobación fallida |
| `COHERENT` | El paquete es consistente consigo mismo | Firma, cadena e inclusión |
| `ISSUER_TRUSTED` | La clave es de quien el verificador reconoce | Directorio externo al paquete |
| `TIMESTAMPED` | Existía antes de una fecha | Token con firma y cadena válidas hasta una raíz externa |
| `WITNESSED` | El historial está vigilado | Cuórum de testigos elegidos por el verificador |

Los niveles de fecha y testigos son independientes: el resultado debe indicar cuáles se cumplen.

### Archivo de política (propuesta)

```json
{
  "policyVersion": 1,
  "issuers": [{"kid": "a1b2c3d4e5f60718", "publicKey": "<64 hex>"}],
  "tsaRoots": ["<certificado DER en hex>"],
  "witnesses": [{"name": "witness.example/w1", "operator": "org-a", "vkey": "<vkey>"}],
  "require": {"issuer": true, "timestamp": true, "witnessQuorum": 2}
}
```

### Tareas

1. `nexus-verify/src/main.rs`: añadir `--policy <archivo>`.
2. `bundle.rs`: tratar `tsa_roots` y `key_directory` del paquete como información declarada, nunca como confianza.
3. `tsa.rs`: verificar CMS, cadena, uso de clave `timeStamping` y validez en la fecha del token. Reutiliza la lógica que ya tiene el gateway, respetando que el crate siga sin E/S y compile a WASM.
4. `verify.rs`: devolver el nivel y la lista `does_not_prove` según lo que falte.
5. Interfaz de verificación: mostrar el nivel con palabras; permitir cargar una política.
6. Publicar las huellas de emisores en un dominio propio, fuera del paquete.

### Pruebas de aceptación

| Ataque | Resultado exigido con política externa |
| --- | --- |
| Paquete completo firmado con claves del atacante | `COHERENT`, con `unknown_issuer` |
| Autoridad de sellado creada por el atacante | Sin `TIMESTAMPED` |
| Token con firma alterada y huella correcta | `INVALID` |
| Sin token cuando la política lo exige | Sin `TIMESTAMPED` y código de salida distinto de cero |
| Paquete sin modificar y política correcta | `ISSUER_TRUSTED` y `TIMESTAMPED` |

**Salida:** los cinco casos en CLI, WASM y vectores. **Riesgo:** llevar X.509 a WASM aumenta tamaño y dependencias; requiere tu aprobación.

## D1. Especificación `nexuszt-evidence/1`

Tamaño: M. Depende de: D0.

### Contenido normativo

| Capítulo | Debe fijar | Valor actual |
| --- | --- | --- |
| Canónico | Tipos admitidos, orden de claves, escapes, profundidad, duplicados | `canonical_strict` |
| Firma | Bytes exactos firmados | `nexus-acp/receipt/v1.2\0` seguido del recibo canónico; v1.1 usa su prefijo |
| Identificador de clave | Derivación | Primeros 8 bytes de SHA-256 de la clave pública, en hex |
| Sobre | Campos | `receipt`, `payloadSha256`, `signatureHex`, `publicKeyHex`, `kid`, `alg` |
| Árbol | Hojas y nodos | `SHA-256(0x00 ‖ hoja)` y `SHA-256(0x01 ‖ izq ‖ der)` |
| Paquete | Campos y obligatoriedad | `receipt`, `leafIndex`, `treeSize`, `root`, `inclusionProof` y opcionales |
| Veredictos | Códigos y orden de comprobación | `VerifyCode` en `verdict.rs` |
| Evolución | Qué exige versión nueva | Por definir |

Confirma los nombres serializados contra los vectores antes de publicarlos.

### Reglas de evolución (propuesta)

- Un campo que cambie lo firmado o el veredicto obliga a una versión nueva.
- Un verificador rechaza versiones y algoritmos que no conoce.
- Nunca se reutiliza un código de error.
- Toda versión publicada conserva sus vectores para siempre.

### Tareas

1. Crear `docs/spec/evidence-v1.md` con ejemplos en bytes, no solo en prosa.
2. Publicar esquema JSON del paquete y de la política.
3. Ampliar vectores: duplicados, profundidad máxima, Unicode, árboles de 1, 2, 3, 7 y 8 hojas, índices límite y algoritmo desconocido.
4. Encargar un segundo verificador, en otro lenguaje, a alguien que no lea tu código.

**Salida:** 100 % de vectores con idéntico nivel y código en ambos verificadores; toda duda del implementador resuelta en el texto.

## D2. Puntos de control compatibles con C2SP

Tamaño: M. Depende de: D1. Hazlo antes de entregar paquetes a clientes.

### Formato actual y formato objetivo

```
ACTUAL
nexus-zt.tlog/v1/<log_id>
<tree_size>
<base64 de la raíz>
-- <witness_id> <base64 de 64 bytes>

OBJETIVO (ejemplo)
evidence.example.com/log/<id-opaco>
<tree_size>
<base64 de la raíz>

— evidence.example.com/log/<id-opaco> <base64(id_clave[4] ‖ firma[64])>
— witness.example/w1 <base64(id_clave[4] ‖ hora[8] ‖ firma[64])>
```

### Reglas exactas

| Elemento | Regla |
| --- | --- |
| Separación | Texto, línea en blanco y líneas de firma |
| Prefijo de firma | Raya larga U+2014 y espacio |
| Identificador de clave | `SHA-256(nombre ‖ 0x0A ‖ tipo ‖ clave_pública)[:4]` |
| Firma del registro | Ed25519, tipo `0x01`, sobre el texto con su salto final |
| Cofirma Ed25519 | Tipo `0x04`, sobre `cosignature/v1\ntime <segundos>\n` más el texto |
| Cofirma poscuántica | ML-DSA-44, tipo `0x06`, con estructura propia |
| Origen | Estable, único y sin nombre del cliente |

Tu código de firma poscuántica usa ML-DSA-65. El estándar de cofirmas define ML-DSA-44 y recomienda que los testigos lo usen. Puedes conservar 65 para recibos o archivo, pero no sirve como cofirma estándar.

### Tareas

1. Reescribir `anchor/checkpoint_note.rs` y `nexus-verify/src/checkpoint_note.rs` sobre un único módulo puro.
2. Crear una clave de punto de control por log, distinta de la de recibos.
3. Publicar la `vkey` de cada log.
4. Sustituir el origen actual por uno opaco.
5. Conservar el lector del formato antiguo solo si ya se entregó algún paquete; marcarlo sin nivel `WITNESSED`.

**Pruebas:** una biblioteca de terceros abre tu nota; la tuya abre la suya; una firma conocida alterada rechaza toda la nota; una firma de clave desconocida se ignora.

## D3. Claves y firmas en manos del cliente

Tamaño: L. Depende de: D1.

### Diseño recomendado: firma de envío

Si el cliente firmara el recibo completo, necesitaría `seq` y `prevHash` antes de firmar, y dos envíos simultáneos chocarían. Es mejor que firme el **envío** y que el servidor lo encadene.

```
firma = Ed25519(clave_cliente,
  "nexuszt/submission/v1\0" ‖ canónico({
    "logId": "…", "schemaId": "…", "payloadCommitment": "<hex>",
    "clientSeq": 41, "clientTime": "2026-12-25T10:00:00Z", "kid": "…"
  }))
```

El bloque firmado viaja dentro del recibo. El formato del recibo no cambia. `clientSeq` delata huecos y duplicados; no delata lo que nunca llegó a numerarse.

### Modalidades

| Modalidad | Dónde vive la clave | Qué puede hacer tu servidor |
| --- | --- | --- |
| Gestionada | Tu almacén de claves | Todo; el cliente confía en ti |
| Dispositivo | Clave no exportable en navegador o teléfono | Omitir o rechazar, no falsificar |
| Organización | Almacén de claves o HSM del cliente | Omitir o rechazar, no falsificar |

En la modalidad de dispositivo, el código que sirves podría pedir firmas indebidas. Para clientes exigentes, ofrece una aplicación o un firmador que no dependa de tu web.

### Ciclo de vida de una clave

| Evento | Regla |
| --- | --- |
| Alta | La autoriza un propietario; prueba de posesión mediante firma de un reto |
| Rotación | La clave anterior firma la nueva |
| Pérdida | Autorización de dos administradores; queda registrada |
| Revocación | Es un recibo; vale desde su posición en el log |
| Firma anterior a la revocación | Sigue siendo válida si un punto de control con fecha confiable la cubría |

### Interfaz propuesta

- `POST /v1/tenant/signing-keys` y `POST /v1/tenant/signing-keys/{kid}/revoke`, solo propietario.
- `POST /v1/records` acepta `submission` y `submissionSignature`.
- Errores: `KEY_UNKNOWN`, `KEY_REVOKED`, `SUBMISSION_SIGNATURE_INVALID`, `CLIENT_SEQ_REPLAY`, `CLIENT_SEQ_GAP`.
- Cada ruta nueva entra en `policy.rs`.

**Pruebas:** con la base de datos y las claves del servidor no se crea un envío válido del cliente; repetir `clientSeq` se rechaza; un hueco queda visible; lo firmado tras la revocación falla.

## D4. Testigos independientes

Tamaño: L. Depende de: D2.

### Estado

`QuorumCheckpointPublisher` implementa 2 de 3, pero solo lo vi construido en pruebas, con cofirmantes locales que firman sin pedir prueba de consistencia. La detección de historiales divergentes vive en memoria del propio publicador. `S3Transport` solo tiene una implementación simulada.

### Protocolo `add-checkpoint`

```
POST <prefijo>/add-checkpoint

old <tamaño ya cofirmado>
<hash de consistencia en base64, uno por línea, máximo 63>

<punto de control firmado por el registro>
```

| Respuesta | Causa | Qué hace tu cliente |
| --- | --- | --- |
| 200 | Cofirma emitida | Verificar y adjuntar |
| 403 | Sin firma válida del registro | Alerta crítica, no reintentar |
| 404 | Origen desconocido | Revisar el alta en el testigo |
| 409 | `old` no coincide | Leer el tamaño devuelto, recalcular la prueba y reintentar |
| 422 | Prueba o raíz incoherente | Incidente: posible reescritura |
| 400 | Petición mal formada | Corregir el error de programación |

Un testigo nunca cofirmado parte de `old 0` y sin prueba. Debe comprobar y guardar de forma atómica antes de responder.

### Secuencia del publicador

1. Fijar tamaño y raíz del log bajo el escritor serializado.
2. Firmar el punto de control.
3. Calcular la consistencia desde el último tamaño aceptado por cada testigo.
4. Enviar en paralelo, con tiempo límite y reintentos con espera creciente.
5. Con cuórum, persistir la nota completa; sin él, estado `WITNESS_PENDING`.
6. Exportar solo paquetes cuyo registro esté cubierto por un punto de control guardado.

### Operación

| Requisito | Criterio |
| --- | --- |
| Independencia | Otra organización, infraestructura y credenciales |
| Cuórum inicial | 2 de 3 |
| Elección | La política del verificador decide en qué testigos confía |
| Vigilancia | Un monitor consulta a cada testigo y compara historiales |
| Privacidad | El testigo recibe origen, tamaño, raíz y pruebas; nunca datos |
| Frecuencia | El tamaño y el ritmo revelan actividad; publicar por lotes |

Métricas: edad del último punto cofirmado, tasa de cuórum, respuestas 409 y 422, y latencia por testigo.

### Pruebas de aceptación

| Escenario | Resultado |
| --- | --- |
| Reescribir una hoja antigua | Los testigos responden 422 o 409 y no cofirman |
| Dos raíces para el mismo tamaño | Rechazo y alerta |
| Un testigo caído | Se alcanza el cuórum |
| Dos caídos | `WITNESS_PENDING`, sin `WITNESSED` |
| Restaurar una copia antigua del log | Los testigos la rechazan; hay guía de recuperación |
| Verificar sin red | La nota guardada basta |

La última restauración es la más peligrosa en operación: una copia atrasada puede dejar el log sin poder avanzar de forma legítima.

## D5. Federación de operadores

Tamaño: L. Depende de: D4 y de un segundo operador real.

| Pieza | Decisión necesaria |
| --- | --- |
| Identidad del operador | Dominio y clave publicados |
| Descubrimiento | Lista firmada de operadores, logs y testigos |
| Admisión y expulsión | Criterios escritos y efecto sobre pruebas ya emitidas |
| Cambios | Propuesta, plazo de comentarios y versión |
| Conformidad | Pasar los vectores para usar el nombre |
| Cierre de un operador | Exportación completa y último punto cofirmado |
| Marca y licencia | Qué es abierto y qué nombre proteges |
| Protección de datos | Responsabilidades entre operadores |

Los logs no necesitan consenso entre sí: cada uno es independiente y comparten formato y testigos.

**Salida:** un paquete emitido por el segundo operador se verifica con tu herramienta, y al revés, sin configuración secreta.

## Orden y puertas

| Puerta | Se abre cuando | Permite afirmar |
| --- | --- | --- |
| G0 | D0 supera los cinco ataques | «Tú decides en qué claves y sellos confías» |
| G1 | Dos verificadores coinciden | «Las reglas son públicas y verificables» |
| G2 | Interoperas con C2SP | «Compatible con testigos estándar» |
| G3 | Firma de cliente en producción | «No podemos firmar por ti», solo en modo soberano |
| G4 | Cuórum externo operativo | «Terceros vigilan el historial» |
| G5 | Segundo operador interopera | «Es un protocolo» |

## Decisiones que necesito de ti

1. ¿Se ha entregado ya algún paquete con el formato de nota actual?
2. ¿Qué modalidad de claves quiere tu primer cliente?
3. ¿Qué organizaciones podrían operar un testigo?
4. ¿Apruebas llevar la verificación X.509 a `nexus-verify`?

## Fuentes

- [C2SP tlog-witness](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md)
- [C2SP signed-note](https://github.com/C2SP/C2SP/blob/main/signed-note.md)
- [C2SP tlog-cosignature](https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md)
