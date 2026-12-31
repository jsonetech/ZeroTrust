# Arquitectura Técnica — Clientes Independientes D2/C2SP (ZeroTrust)

Este documento describe la arquitectura implementada para los **7 clientes verificadores D2/C2SP** y los **7 servidores MCP** del repositorio [ZeroTrust](../README.md), alineada 1:1 con el código fuente, las librerías criptográficas reales y la suite de validación cruzada en `testdata/vectors/manifest.json` (24 vectores).

---

## 1. Principios de diseño

1. **Paridad de contrato sin dependencias cruzadas:** cada lenguaje implementa íntegramente el parser, el modelo de política, las primitivas criptográficas y la máquina de estados de quórum sin FFI al cliente Go.
2. **Criptografía real (0 stubs):** tanto Ed25519 (`0x04`, `0x01`) como ML-DSA-44 FIPS 204 (`0x06`, `public_key = 1312 B`, `signature = 2420 B`, `payload = 2432 B`) se verifican offline contra `canonical_text`.
3. **Normalización y parseo estricto:**
   - Normalización CRLF → LF antes de dividir líneas.
   - Validación estricta de base64 RFC 4648 (sin whitespace, longitud múltiplo de 4, padding canónico validado por round-trip).
   - Validación estricta de `tree_size` (`u64` sin ceros a la izquierda salvo `"0"`) y `root.bin` (`32` bytes).
   - Prefijo obligatorio `— ` (U+2014 + `0x20`) en todas las líneas de firma.
4. **Deduplicación por operador (B2):** si la política está presente y mapea `witness_id -> operator`, el quórum cuenta operadores distintos; si un testigo repite `witness_id` en la misma nota, se ignora el duplicado.
5. **Fail-closed y clasificación uniforme de errores:** todos los clientes mapean errores de parseo/estructura a `4`, integridad/cripto a `10`, quórum/legacy/fail-open a `17`, y ausencia de firma de log requerida por política a `18`.

---

## 2. Arquitectura por capas (idéntica en los 7 clientes)

```mermaid
flowchart TD
    A["CLI / Entrada\n(--note | bundle-dir, witness-keys-dir, --policy, --allow-unverified, --json)"] --> B["Policy Loader\n(JSON policy_version=1 + witness-keys/*.hex; S1 hex/base64)"]
    B --> C["D2 Parser\n(CRLF->LF -> canonical_text -> 68 / 76 / 2432 B)"]
    C --> D["Crypto Engine\n(SHA-256 key_id + Ed25519 + ML-DSA-44 FIPS 204)"]
    D --> E["Quorum Engine\n(B1 LogVkey -> Fail-open / A3 -> 2-of-N operadores distintos -> VerdictOutput)"]
```

---

## 3. Detalles de implementación por lenguaje

| Lenguaje | Módulos principales | Particularidades técnicas |
|---|---|---|
| **Go** | `cmd/verify-d2/main.go`, `internal/d2note/{crypto,note,verify}.go` | Usa `crypto/mldsa` nativo de Go 1.27; `mergeWitnessKeysIntoPolicy` fusiona `witness-keys/*.hex` sobre la política sin sobreescribir operadores ya declarados. |
| **TypeScript** | `typescript/src/d2note/{crypto,parser,policy,verify}.ts`, `cli.ts` | ESM (`NodeNext`), `BigInt` para validación `u64`, `ed25519.etc.sha512Sync` habilitado para verificación síncrona; `@noble/post-quantum/ml-dsa` (`ml_dsa44.verify`). Requiere Node `>=26.0.0`. |
| **Python** | `python/src/d2note/{crypto,parser,policy,quorum,__main__}.py` | Empaquetado PEP 621 (`pyproject.toml`), `cryptography` para Ed25519 y `dilithium_py.ml_dsa.ML_DSA_44` para ML-DSA-44. |
| **C#** | `csharp/src/{Crypto,Policy,Parser,Quorum,Program}.cs` | `.NET 11.0` con `BouncyCastle.Cryptography` 2.6.2 (`Ed25519Signer`, `MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: true)`). |
| **Java** | `java/src/main/java/com/jsonetech/d2note/{Crypto,Policy,Parser,Quorum,Main}.java` | JDK 17+ (`OpenJDK 21`), `bcprov-jdk18on` 1.80 (`org.bouncycastle.pqc.crypto.mldsa.MLDSASigner`), `jackson-databind`. |
| **C** | `c/include/d2note/*.h`, `c/src/{crypto,json_mini,parser,policy,quorum,main}.c` | C11 estricto (`-Wall -Wextra -Werror`), parser JSON embebido sin dependencias extra (`json_mini`), `OpenSSL EVP`, `libsodium`, `liboqs 0.12.0`. |
| **Swift** | `swift/Sources/D2Note/*.swift`, `Sources/D2NoteCLI/main.swift`, `Sources/{COQS,CSodium,COpenSSL}` | Compilación condicional `#if canImport(CryptoKit)` en Apple y shims C (`OpenSSL`/`libsodium`) en Linux, siempre usando `COQS` (`liboqs`) para ML-DSA-44. |

---

## 4. Suite de validación cruzada (`testdata/vectors/manifest.json`)

El generador [`tools/gen-vectors/main.go`](../tools/gen-vectors/main.go) (con flags `-seed`, `-variants` y `-out`) produce **24 vectores deterministas** cubriendo:
- `T1_ed25519_quorum_ok` (con clave base64 C2SP `S1`)
- `T2_mldsa44_plus_ed25519_ok` (payload real de 2432 B)
- `T3_mldsa44_tampered_fail` (alteración de 1 bit en firma ML-DSA-44)
- `T4_no_keys_fail` (exit `17`, estricto A3), `A3_allow_unverified_unverified` (`UNVERIFIED`, exit `17`), `A3_zero_cosigs_no_keys_fail` (exit `17`), `A3_zero_cosigs_with_keys_fail` (exit `10`)
- `T5_security_fail_open_fixed`, `T6_legacy_origin`, `T7_missing_separator`, `T8_bad_prefix_dashdash`, `T9_duplicate_witness_id`, `T10_no_signatures`, `T11_crlf_line_endings`
- `B1_log_sig_required_missing`, `B1_log_sig_valid_ok`, `B1b_log_sig_invalid`, `B2_same_operator_fail`, `B3_custom_origin_ok`
- `SEC1–SEC5` (incl. `SEC4_log_sig_does_not_inflate_witness_count` exit `17` y `SEC5_raw_64b_ed25519_rejected` exit `4`)

`tools/verify-all-clients.py` (ejecutado en CI en el job `cross-client-matrix` de `.github/workflows/ci.yml`) valida los 24 casos pasando `--allow-unverified` cuando el manifiesto lo indica. Todos los clientes producen exactamente el mismo `ok`, `status`, `exit_code` y `key_id`.
