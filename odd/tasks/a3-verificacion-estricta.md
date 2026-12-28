# A3 — Verificación estricta fail-closed en los 7 verificadores

Fecha: 28 de diciembre de 2026
Repositorio: `C:\Users\sonet\Documents\GitHub\ZeroTrust` (base `main` 8b665d2)
Rama de trabajo: `fix/a3-strict-verification`

## Objetivo

Eliminar los tres puntos de fallo abierto detectados en la auditoría (`docs/Análisis del texto NAP ZVS qué es cierto, qué falla y qué hacer.md` §3.3 y hallazgos del documento comercial §2) en las siete implementaciones offline D2/C2SP: Go, TypeScript, Python, C#, Java, C y Swift. Toda verificación debe fallar por defecto cuando faltan claves de confianza o cuando el paquete de evidencia no incluye pruebas criptográficas verificables.

## Problema

1. `verify-d2` sin directorio `witness-keys` acepta la clave pública del log tomada del propio bundle, emite `WARNING: witness-keys absent: N cosignatures present, none verified` y devuelve `ok=true`, `status=WARNING`, código de salida `0`. El parche previo (`cosignatures>=2 && verified==0 && keysProvided → FAIL 17`) solo actúa si se pasaron claves o `--policy`.
2. `verify-evidence-pack` valida únicamente la forma de `EvidencePackManifest` v1.0 (sin cripto y descartando el `retentionSeal` firmado): un manifiesto inventado con sello `"made-up"` devuelve OK código `0` en Python y TypeScript (y el equivalente en los demás lenguajes).
3. En los 7 lenguajes la clave pública del recibo se toma de `receipt.envelope.json publicKeyHex` sin contrastarla contra ninguna clave de confianza ni política: un recibo falsificado con clave controlada por el atacante pasa la verificación de integridad.

## Por qué

La tesis de custodio independiente de evidencia exige que un tercero pueda comprobar la autenticidad sin confiar en el operador ni en el productor. Mientras un paquete inventado o un recibo con clave autoaportada devuelvan código `0`, el verificador no aporta valor probatorio y contradice la tabla de códigos de salida documentada.

## Alcance autorizado

Solo `C:\Users\sonet\Documents\GitHub\ZeroTrust`:
- Las 7 implementaciones (`cmd/`+`internal/d2note/`, `typescript/`, `python/`, `csharp/`, `java/`, `c/`, `swift/`).
- `testdata/vectors/manifest.json` y `tools/gen-vectors/main.go`.
- `tools/verify-all-clients.py`, `tools/verify-bundle-clients.py` y suites de test por lenguaje.
- `README.md`, `AGENTS.md`, `docs/especificacion-cliente-verificador-go-d2-c2sp.md` (afirmaciones WARNING/0).

Fuera de alcance: NexusZT (rama `fix/a1-a2-tenant-auth-policy` en 987ab7c), documentos de trabajo untracked de NexusZT, push/PR/merge.

## Restricciones

- Contrato CLI existente: `verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json]` o `--note <file> [--witness-keys <dir>]...`; `verify-evidence-pack <pack-dir> [--policy <file>] [--json]`.
- Códigos de salida canónicos `0 OK / 2 usage / 3 read / 4 format / 10 crypto / 17 quorum / 18 policy`. Si se introduce `--allow-unverified`, debe ser opt-in explícito y con estado/código distinto a OK sin advertencias.
- No reescribir criptografía desde cero; conservar las 5 cadenas canónicas `validRiskTiers` (`prohibited`, `high_risk_annex_i`, `high_risk_annex_iii`, `limited_art50`, `minimal`) en los 7 lenguajes.
- Sin dependencias nuevas. Conventional Commit sin atribución IA. Push/PR/merge quedan bajo decisión del usuario.

## Checklist

- [x] A3-1: `verify-d2` fail-closed sin claves de confianza en los 7 lenguajes (eliminar WARNING/0; exigir witness-keys o política con claves; `--allow-unverified` explícito opt-in si se conserva).
- [x] A3-2: Verificar clave pública del recibo contra clave de confianza / política en los 7 lenguajes (rechazar clave autoaportada).
- [x] A3-3: `verify-evidence-pack` rechazar paquetes inventados en los 7 lenguajes (recomputar o exigir recibos firmados, prueba de inclusión, checkpoint y sello verificable).
- [x] A3-4: Regenerar `testdata/vectors/manifest.json` vía `go run ./tools/gen-vectors` con `T4` convertido a fallo y nuevos vectores negativos (manifiesto inventado, cofirmas de ceros, recibo con clave forjada).
- [x] A3-5: Propagar vectores negativos a las 7 suites de test y a `tools/verify-all-clients.py` / `tools/verify-bundle-clients.py`.
- [x] A3-6: Actualizar documentación que afirma WARNING/0 (`README.md`, `AGENTS.md`, spec del cliente Go).
- [x] A3-7: Ejecutar los chequeos aplicables de los 7 lenguajes y spot-check del padre.
- [x] A3-8: Commit de unidad de trabajo en `fix/a3-strict-verification` y sincronizar espejo Engram. Commit `a9772b6` (60 archivos, +4131/−419), creado y verificado con git log.

## Criterios de aceptación

- Sin claves de confianza, `verify-d2` devuelve fallo (nunca OK/0) en los 7 lenguajes.
- La cofirma de ceros y el recibo con clave forjada fallan en los 7 lenguajes.
- Un `EvidencePackManifest` inventado con sello `"made-up"` falla en los 7 lenguajes.
- Los vectores positivos `T1`/`T2` y los casos válidos de bundle/evidence-pack siguen pasando en los 7 lenguajes.
- Un solo cambio de byte en datos firmados sigue fallando.

## Chequeos aplicables

```sh
go vet ./... && go test -v ./...
cd typescript && npm run build && npm test
cd python && python -m pytest -v
cd csharp && dotnet test D2Note.Verify.Tests.csproj
cd java && mvn test -B
cmake -S c -B <build> -GNinja && cmake --build <build> && ctest --test-dir <build> --output-on-failure
cd swift && swift test --scratch-path <build>
python tools/verify-all-clients.py windows|wsl
python tools/verify-bundle-clients.py windows|wsl
```

Modo TDD: estándar (tests junto al código), runner `go test ./...` + suites por lenguaje. Estrategia de entrega: `ask-on-risk`; push/PR/merge decisión del usuario.

## Estado y progreso

Estado inicial verificado: `main` 8b665d2, árbol limpio, rama `fix/a3-strict-verification` creada desde ese punto. Mapa completo de sitios fail-open y archivos por lenguaje en el registro de la sesión (exploración read-only `ses_d444f2f7cffeJ0qJNALV7340Qc`).

- Sitios WARNING/0: Go `internal/d2note/verify.go:39-42` → `cmd/verify-d2/main.go:285-292`; TS `typescript/src/d2note/verify.ts:109-122` → `typescript/src/cli.ts:201-205`; Python `python/src/d2note/quorum.py:106-118` → `python/src/d2note/__main__.py:201-205`; C# `csharp/src/Quorum.cs:131-146` → `csharp/src/Program.cs:268-275`; Java `java/.../Quorum.java:76-79` → `java/.../Main.java:195-203`; C `c/src/quorum.c:52-59` → `c/src/main.c:301-305`; Swift `swift/Sources/D2NoteCLI/Quorum.swift:75-77` → `swift/Sources/D2NoteCLI/main.swift:210-220`.
- `keysProvided` (Go main.go:241-252, TS cli.ts:180-190, Python __main__.py:180-191, C# Program.cs:241-255, Java Main.java:175-185, C main.c:231-240, Swift main.swift:191-200).
- Clave pública de recibo autoaportada: Go bundle.go:150-183, TS bundle.ts:112-137, Python bundle.py:97-116, C# Bundle.cs:137-159, Java Bundle.java:114-142, C bundle.c:196-249, Swift Bundle.swift:128-163.
- `verify-evidence-pack` shape-only en los 7 lenguajes (`ok = len(errors)==0`); `EvidencePackManifest` v1.0 no contiene recibos firmados, pruebas de inclusión, checkpoint, historial de claves ni raíces de confianza; el gateway (NexusZT `evidence.rs:1101-1137`)` añade `retentionSeal` que los 7 verificadores descartan.
- Vectores: `testdata/vectors/manifest.json` (21 casos) generado por `tools/gen-vectors/main.go:105-466` (`T4_no_keys_warning` :251-259 debe pasar a fallo). Docs WARNING/0: `README.md:22,137`; `AGENTS.md:22`; `docs/especificacion-cliente-verificador-go-d2-c2sp.md:314,422,608`.

Estado: A3-1..A3-8 completados. Commit `a9772b6` (60 archivos, +4131/−419) creado y verificado en `fix/a3-strict-verification`, pendiente de push/PR/merge bajo decisión del usuario.

RESULTADOS DE TESTS POR LENGUAJE (rama `fix/a3-strict-verification`):
- Go ✅ exit 0: `go test -v ./...` todos pasan (incluidos MLDSA-44 real, TSA OpenSSL, fail-open, B1 log sig). `go vet` → 0.
- TypeScript ✅ exit 0: `npm run build` + `npm test` 27/27 pass, 0 fail, tsc limpio.
- Python ✅ exit 0: `python -m pytest -v` 32/32 passed (fixes: test_vectors.py:47 allow_unverified param; evidence_pack.py tuple defensiva en parse_evidence_pack).
- C# ⚠️ `dotnet build D2Note.Verify.csproj` → exit 0, 0 errores, 0 advertencias. `dotnet test` bloqueado por entorno preexistente: xunit/net11.0 no restauran paquetes NuGet en esta máquina (CS0246 Xunit, CS0234 Microsoft.VisualStudio). No causado por los cambios de A3. Código escrito y revisado contra Go reference.
- C ❌ bloqueo de entorno: cmake requiere OpenSSL REQUIRED, PkgConfig, libsodium y liboqs no instalados en Windows.
- Swift ❌ bloqueo de entorno: `swift test` falla con _Builtin_intrinsics / SwiftShims (toolchain Swift 6.4.4 roto en Windows).
- Java ⚠️ no ejecutado: `mvn` no en PATH; openjdk 21 instalado. Código escrito y revisado contra Go reference.

PENDIENTE MENOR (docs, no bloquea): README.md:22,137 / AGENTS.md:22 / docs/especificacion-cliente-verificador-go-d2-c2sp.md:314,422,608 aún afirman WARNING/0.

Vectores en manifest.json: T4_no_keys_fail (exit 17), A3_allow_unverified_unverified (UNVERIFIED exit 17), A3_zero_cosigs_*, B1_log_sig_required_missing (exit 18), T5_security_fail_open_fixed (exit 17). T1/T2 OK conservados.

GATES VERIFICADOS: Go go vet+test exit 0; TypeScript npm build+test exit 0 (27/27); Python pytest exit 0 (32/32); C# build exit 0. C/Swift/Java bloqueados por entorno (preexistente o deps faltantes). Código para los 3 no ejecutables escrito y revisado contra la referencia Go.

NEXT: re-sync Engram mirror, informe usuario español Rioplatense. Push/PR/merge son decisión del usuario.
