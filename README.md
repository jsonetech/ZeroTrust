# ZeroTrust — cliente verificador D2/C2SP

Módulo Go independiente de NexusZT que verifica **offline** notas de checkpoint D2/C2SP.

## ¿Qué hace

Lee un bundle de checkpoint (`checkpoint.json`, `root.bin` y `checkpoint.note`) y verifica las firmas de testigos (quórum 2-of-3), el cuerpo canónico de la nota, y la raíz Merkle contra el JSON. Emite un veredicto final `OK`, `WARNING` o `FAIL` con códigos de salida `0`, `1` y `2` (legacy `nexus-zt.tlog/v1` → `2`).

## Requisitos

- Go 1.27+
- Solo stdlib (sin dependencias externas)

## Instalación

```bash
go build ./...
```

## Uso

```bash
go run ./cmd/verify-d2 <bundle-dir> [witness-keys-dir]
```

Argumentos:
- `<bundle-dir>` — carpeta con `checkpoint.json`, `root.bin` y `checkpoint.note` (obligatorio).
- `[witness-keys-dir]` — carpeta con las claves públicas de testigo (opcional).

Códigos de salida:
- `0` — OK (verificación exitosa)
- `1` — fallo de verificación
- `2` — formato legacy `nexus-zt.tlog/v1`

Los errores se escriben en stderr con prefijo `FAIL:`.

## Estructura

```
cmd/verify-d2/main.go      # punto de entrada CLI (package main)
internal/d2note/           # librería de parsing y verificación (package d2note)
  note.go                  # parseo de nota D2, cuerpo canónico, firmas, CRLF→LF
  crypto.go                # DerivarKeyID, VerificarEd25519, TipoDePayload, etc.
  verify.go                # quórum 2-of-3, VerificarRootContraJSON, LeafIndexValido
  note_test.go             # tests (testing estándar, t.TempDir para bundles)
go.mod                     # module github.com/jsonetech/ZeroTrust/cliente-verificador-go-d2-c2sp, go 1.27
go.sum
```

## Comandos

```bash
go build ./...    # compila todo
go vet ./...      # análisis estático
go test ./...     # todos los tests (paquete internal/d2note)
go run ./cmd/verify-d2 <bundle-dir> [witness-keys-dir]
```

## Convenciones

- Sin dependencias externas: solo stdlib de Go.
- Especificación: `docs/especificacion-cliente-verificador-go-d2-c2sp.md`.
- Tareas ODD: `odd/tasks/cliente-verificador-go-d2-c2sp.md`.
- `.atl/` es infraestructura de OpenCode (skill registry), no parte del proyecto.
- No hay CI ni pre-commit configurados.

## Licencia

Privado / interno.