# ODD Feature Document — MCP Servers para 6 lenguajes (TS, Python, C#, Java, C, Swift)

## Objective
Implementar servidores MCP (Model Context Protocol) sobre stdio JSON-RPC 2.0 para los 6 lenguajes restantes del repositorio ZeroTrust: TypeScript, Python, C#, Java, C y Swift. Cada servidor expone 3 herramientas de solo lectura (verify_d2, verify_evidence_pack, explain_verdict) con fail-closed obligatorio, interfazando directamente con la librería de verificación existente de cada lenguaje.

## Problem / Why
Ya existe el servidor MCP en Go (mcp-server/main.go) completamente implementado y testeado. Los 6 lenguajes restantes no tienen servidor MCP, lo que impide que agentes de IA los invoquen a través del protocolo MCP estandarizado. Cada lenguaje ya tiene su implementación de verificación D2/C2SP completa; solo falta la capa MCP stdio sobre cada una.

## Scope (authorized)
- **mcp-server/** para cada lenguaje bajo el raíz del repo: `typescript/mcp-server/`, `python/mcp-server/`, `csharp/mcp-server/`, `java/mcp-server/`, `c/mcp-server/`, `swift/mcp-server/`
- Cada servidor MCP debe:
  - Ejecutar sobre stdio con JSON-RPC 2.0 (un mensaje por línea)
  - Exponer 3 herramientas: `verify_d2`, `verify_evidence_pack`, `explain_verdict`
  - Aceptar flags de inicio: `--trusted-key` (repeatable, Ed25519 hex 32 bytes), `--trusted-policy` (PATH), `--parse-only`
  - Fail-closed: sin trusted keys nunca devolver OK/0; UNVERIFIED con salida ≠ 0
  - `verify_d2` requiere `receipt.publicKeyHex` coincida con trusted key del servidor; sin trusted keys o clave no coincidente → exit 17 o 18
  - `verify_evidence_pack` rechaza paquetes fabricados → exit 18 o 10
  - `explain_verdict` traduce código de salida o estado a lenguaje natural
- Interfaz con la librería existente de cada lenguaje (no reimplementar lógica de verificación)
- Tests unitarios por lenguaje cubriendo los 5 vectores negativos obligatorios + caso OK + explain_verdict

## Out of scope
- Reimplementar lógica criptográfica de verificación (ya existe en cada lenguaje)
- Cambiar contratos de exit codes (0/2/3/4/10/17/18)
- Transporte HTTP Streamable (solo stdio por ahora)
- Commits, push, PR (decisiones del usuario bajo política ordinaria del repositorio)

## Constraints
- Cada lenguaje usa su propia librería D2/C2SP existente (import directa, no shell)
- TypeScript: Node 26.15.1, imports ES modules desde ./d2note/index.js
- Python: Python 3.15, imports desde paquete d2note existente
- C#: .NET 11, imports desde D2Note.Verify namespace
- Java: OpenJDK 21, imports desde com.jsonetech.d2note
- C: CMake + Ninja + liboqs 0.12.0, imports desde d2note/*.h
- Swift: Swift 6.4.4 + liboqs 0.12.0, imports desde D2Note módulo
- Fail-closed por defecto; trusted keys solo desde flags de startup, nunca desde el modelo

## Acceptance Criteria
1. Cada servidor MCP compila y ejecuta sin errores
2. `tools/list` retorna las 3 herramientas correctamente
3. `initialize` retorna JSON-RPC 2.0 válido
4. Los 5 vectores negativos obligatorios pasan por lenguaje
5. Caso OK pasa por lenguaje
6. `explain_verdict` funciona por lenguaje
7. Fail-closed verificado: sin trusted keys → nunca OK/0

## Tasks (stable IDs)
| ID | Task | Status | Acceptance / Check |
|----|------|--------|--------------------|
| M-01 | TypeScript MCP server: stdio JSON-RPC 2.0 + 3 herramientas | done | compila con npm run build, tools/list OK — `npx tsc --noEmit` exit 0 |
| M-02 | TypeScript MCP server: tests unitarios (5 vectores negativos + OK + explain) | done | `npx vitest run` → 12/12 PASSED (OK real-signed→0, no-keys→17, allow-unverified→UNVERIFIED/17, logvkey→18, seal fabricado→10, seal alterado→10, pack sin trust keys→18, explain_verdict ×5) |
| M-03 | Python MCP server: stdio JSON-RPC 2.0 + 3 herramientas | done | smoke test stdio verificado: initialize/tools/list/tools/call/ping OK; flags --trusted-key/--trusted-policy/--parse-only |
| M-04 | Python MCP server: tests unitarios (5 vectores negativos + OK + explain) | done | `python -m pytest mcp-server/test_mcp_server.py -v` → 39/39 PASSED; suite completa 71/71 (32 preexistente + 39 nueva) |
| M-05 | C# MCP server: stdio JSON-RPC 2.0 + 3 herramientas | done | dotnet build verde (D2Note.McpServer.csproj, ProjectReference → D2Note.Verify) |
| M-06 | C# MCP server: tests unitarios (5 vectores negativos + OK + explain) | done | `dotnet test csharp\mcp-server\tests\D2Note.McpServer.Tests.csproj` → 39/39 PASSED (rebuild limpio reproduce 39/39) |
| M-07 | Java MCP server: stdio JSON-RPC 2.0 + 3 herramientas | done | compila con mvn compile — módulo java/mcp-server/ con shaded jar ejecutable |
| M-08 | Java MCP server: tests unitarios (5 vectores negativos + OK + explain) | done | mvn test verde → 80/80 (49 MCP nuevas + 31 librería reparadas) |
| M-09 | C MCP server: stdio JSON-RPC 2.0 + 3 herramientas | done | c/mcp-server/ CMake+libmcpd2 (static d2note de ../src) — compila con Ninja en WSL2, 126/126 |
| M-10 | C MCP server: tests unitarios (5 vectores negativos + OK + explain) | done | test_mcp_server 126/126 PASS + ctest 2/2 (unit + stdio smoke) + parent 2/2 |
| M-11 | Swift MCP server: stdio JSON-RPC 2.0 + 3 herramientas | done | swift/mcp-server/ SwiftPM package separado con path-dependency (product ref package:"swift"); swift build OK en WSL2 |
| M-12 | Swift MCP server: tests unitarios (5 vectores negativos + OK + explain) | done | 13/13 MCP tests + parent 7/7 (reparado) + stdio smoke OK |

## Progress / Verification Evidence
- Referencia: servidor MCP en Go ya implementado y testeado (mcp-server/main.go, 8 tests, todos PASSED)
- Cada lenguaje ya tiene librería de verificación D2/C2SP completa con el mismo contrato de exit codes
- Contrato CLI unificado documentado en AGENTS.md
- [M-01/M-02] TypeScript MCP server COMPLETO: typescript/mcp-server/src/index.ts (stdio JSON-RPC 2.0, 3 tools, flags --trusted-key repeatable/--trusted-policy/--parse-only, fail-closed, importa ../../src/d2note/index.js). `npx tsc --noEmit` exit 0, `npx vitest run` 12/12 PASSED. Fixes aplicados: exports faltantes en 3 funciones; campos camelCase de StrictEvidencePackVerdict; campos requeridos en catch-block (retentionClass, retentionSealReceiptId, warnings). Aprendizajes clave TS: prefijo em-dash U+2014 obligatorio en líneas de firma; payloads cosig 76 bytes (keyId[4]||ts[8]||sig[64]); seal JSON camelCase (alg, kid, payloadSha256, publicKeyHex, signatureHex); policy JSON snake_case con key_id=deriveKeyId(origin,0x01,pub); firma real vía @noble/ed25519 v2 (getPublicKey/sign, sha512Sync seteado por crypto.ts).
- [M-03/M-04] Python MCP server COMPLETO: python/mcp-server/main.py (29.9 KB, stdio JSON-RPC 2.0, 3 tools, mismas flags, fail-closed, importa d2note existente, solo stdlib) + test_mcp_server.py (21.7 KB, 39 tests) + README.md. `python -m pytest mcp-server/test_mcp_server.py -v` → 39/39 PASSED; suite completa 71/71. Fix: test fail-open guard usaba wrong witness key (key_id mismatch → EXIT_CRYPTO 10 antes del guard A3); corregido con tampered_sig_note() (key_ids/timestamps reales, un byte de firma corrupto → keys provided, 0 verified → FAIL 17). Nota fail-closed: server --trusted-key son receipt keys (solo autentican retention seals); verify_d2 requiere witness keys para quórum → sin witness keys nunca OK/0. Smoke tests stdio completos: initialize/tools/list/tools/call (sin keys→17, con keys→0, pack sin trusted→18, con trusted→0)/explain_verdict/ping/--parse-only.
- [M-05/M-06] C# MCP server COMPLETO: csharp/mcp-server/ (D2Note.McpServer.csproj net11.0 ProjectReference → ../D2Note.Verify.csproj; ServerConfig, ServerFlags, PolicySources — merge manual de witness dirs porque PolicyLoader.MergeWitnessKeys descarta ReceiptKeys, Tools, ToolSpecs, JsonRpc System.Text.Json, Program, README) + tests/ (xunit 2.9.3, Fixtures con firmas Ed25519 reales vía BouncyCastle). `dotnet test` → 39/39 PASSED, rebuild limpio reproduce 39/39. 7 vectores obligatorios + 32 tests espejo de Python (fail-open guard→17, server receipt keys nunca satisfacen quórum witness, capa JSON-RPC completa: initialize/notification silenciada/ping/tools list/unknown −32601/parse error −32700/invalid request −32600/tools-call fail-closed/isError/serve end-to-end, flag parsing). Smoke stdio completo en d2note-mcp-server.exe. Fixes: CS0136 local shadowing; BOM en primera línea stdout con `new UTF8Encoding(false)`; `<Compile Remove="mcp-server\**\*.cs" />` añadido a D2Note.Verify.csproj y D2Note.Verify.Tests.csproj (2 líneas aditivas — SDK csprojs globean el árbol completo, CS0017 doble entry point). Fallas preexistentes NO tocadas: csprojs compartiendo obj/, bug `using Org.BouncyCastle.Crypto;` en tests/EvidencePackTests.cs. dotnet test FUNCIONA para el proyecto nuevo (el bloqueo histórico no era xunit).
- [M-07/M-08] Java MCP server COMPLETO: java/mcp-server/ (13 archivos; pom.xml módulo standalone dependiendo de d2note-verify:1.0.0, reusa Jackson 2.18.11 + BouncyCastle 1.85, maven-shade-plugin jar ejecutable con stripping de firmas BC; README, .gitignore; fuentes com/jsonetech/d2note/mcp/{ServerConfig,ServerFlags,PolicySources,Tools,ToolSpecs,JsonRpc,Program}.java + tests {Fixtures,McpServerToolsTest,McpServerProtocolTest}.java). REPARACIÓN CRÍTICA PREVIA: la librería Java committeada NO compilaba en HEAD (EvidencePack.verifyRetentionSeal declaraba int[] pero delegaba a verifyRetentionSeal0 devolviendo SealResult — leftover del refactor A3 f7471bc; tests con imports faltantes, import inexistente org.bouncycastle.security.Security, APIs int[]/4-arg viejas). Reparación quirúrgica de exactamente 3 archivos: EvidencePack.java (tipo de retorno SealResult; parseDocument/ParsedDocument public), EvidencePackTest.java (4 imports + campo MAPPER, import bogus eliminado, 3 call sites migrados a res.code()), D2NoteTest.java (allow_unverified desde vector cases, espejo de python/tests/test_vectors.py). TESTS: McpServerToolsTest 34/34, McpServerProtocolTest 15/15, librería D2NoteTest 25 + EvidencePackTest 6 = 31 → total 80/80. Diseño: --trusted-key son receipt keys solo (nunca satisfacen quórum witness — testeado); PolicySources merge manual de witness dirs (Policy.mergeWitnessKeys descarta receipt keys silenciosamente, mismo trap que C#); fuentes per-call inválidas ignoradas; logs stderr, UTF-8 sin BOM. 9 vectores obligatorios: pack fabricado→10, manifest alterado 1 byte→10, fail-open guard→17 incluso con allow_unverified, OK→0. Comandos (Kali WSL2, OpenJDK 21): `wsl -d kali-linux -e bash -lc "cd /mnt/c/Users/sonet/Documents/GitHub/ZeroTrust/java && mvn install -B"` → 31/31; `cd java/mcp-server && mvn test -B` → 49/49. Smoke stdio vía Temp/opencode/d2mcp_smoke.sh: initialize→2024-11-05/zerotrust-d2-mcp/0.1.0, notifications silenciadas, tools/list→3 schemas, tools/call OK, unknown→−32601, bad JSON→−32700, --parse-only→0. Descubrimientos en engram (topic zerotrust/java-mcp-server).
- [M-09/M-10] C MCP server COMPLETO (implementación directa tras 3 fallos de proveedor del subagente): c/mcp-server/ (CMakeLists.txt — static lib d2note desde ../src + libmcpd2 {server,mcp_json,policy,tools} + exe mcp_server + tests; deps OpenSSL+libsodium+liboqs 0.12.0 pkg-config; include/{mcpd2_json,mcpd2_policy,mcpd2_server,mcpd2_tools}.h; src/{main.c,mcp_json.c,policy.c,server.c,tools/*.c}; tests/test_mcp_server.c 50KB; stdio_smoke.sh; .gitignore; README.md). RESULTADOS: 126/126 unit tests PASS (9 grupos vectoriales completos + capa JSON-RPC parse −32700/unknown −32601/invalid −32600 + flags + serve), ctest 2/2 (unit + smoke), parent 2/2 sin regresión. BUG LATENTE ENCONTRADO Y CORREGIDO en c/src/json_mini.c: números negativos → is_uint=!neg arrancaba false y el loop de dígitos NUNCA acumulaba magnitud (uint_val=0 para cualquier negativo; los 6 fallos g9 leían códigos de error JSON-RPC como 0). Fix en 4 puntos: is_neg field en jm_value (c/include/d2note/json_mini.h, calloc-safe), parser numérico reescrito (acumula siempre hasta overflow; is_uint=!neg&&!ovf&&!frac; is_neg=neg&&!ovf&&!frac; comportamiento positivo IDÉNTICO), server.c id_to_json ids negativos como "-%lld", jnum() test helper lee is_neg. Cache Windows build/ errónea eliminada. Comandos: `cmake -S c -B /tmp/d2note-c-build -GNinja && cmake --build /tmp/d2note-c-build && ctest --test-dir /tmp/d2note-c-build`; `cmake -S c/mcp-server -B /tmp/d2mcp-c-build -GNinja && cmake --build /tmp/d2mcp-c-build && ctest --test-dir /tmp/d2mcp-c-build --output-on-failure`. Descubrimiento json_mini guardado en engram (id 7978, relation related con C# MCP id 7973).
- [M-11/M-12] Swift MCP server COMPLETO: swift/mcp-server/ paquete SwiftPM SEPARADO con path-dependency del padre (products referenciados como .product(name:"D2Note", package:"swift") — SwiftPM deriva identidad del basename del path; SIN cambios al Package.swift del padre). 15 archivos: Package.swift, README.md, .gitignore, stdio_smoke.sh, Sources/D2NoteMcpServer/{ServerConfig,PolicySources,ToolSpecs,Tools,JsonRpc,ServerMain}.swift, Sources/D2NoteMcpServerCLI/main.swift, Sources/CSodiumFixtures/{module.modulemap,shim.h} (bindings libsodium solo-tests para firmas Ed25519 reales), Tests/D2NoteMcpServerTests/{Fixtures,McpServerTests}.swift. HALLAZGO CRÍTICO: el paquete padre swift estaba ROTO en HEAD — el commit A3 f7471bc agregó código Swift nunca compilado (su mensaje decía 'toolchains not installed locally'). 5 reparaciones mínimas: EvidencePack.swift (public init explícito en ParsedDocument — inits sintetizados son internal → construcción cross-module fallaba; verifyShape devuelve out-of-envelope count con paridad Go), Policy.swift (public inits explícitos en LogVkey/WitnessPolicy, mismo trap), D2NoteCLI/main.swift (Policy.parseJSON(polData) — A3 usaba label inexistente data:; let pd → var pd), D2NoteTests.swift (harness pasa allow_unverified del vector, paridad C/Java). TESTS: padre 7/7 PASS (era build failure en HEAD; scratch /tmp/d2note-swift-build-644), MCP nuevo 13/13 PASS (/tmp/d2mcp-swift-build-644) — 9 vectores + edges + serve + flags. Smoke stdio completo (stdio_smoke.sh): parse-only, initialize/ping/tools-list/call fail-closed/explain, −32700, −32601, sin BOM, notification silenciada; end-to-end bundle compartido T1: con witness keys → ok:true exit 0 verified 2; sin keys → FAIL 17. TRAPS resueltos: Policy.mergeWitnessKeys descarta receipt keys → PolicySources merge MANUAL (anclas servidor + policy file + witness dirs, dedup); crypto_sign_detached necesita SK de 64 bytes de crypto_sign_seed_keypair NO el seed de 32 (seed produce firmas no verificables silenciosamente). Descubrimientos en engram (project ZeroTrust).

## Next Step
TODOS los 7 MCP servers COMPLETOS (Go 8, TypeScript 12/12, Python 39/39, C# 39/39, Java 80/80, C 126/126, Swift 13/13). Reporte final entregado al usuario. SIN commits/pushes — decisión pendiente del usuario.