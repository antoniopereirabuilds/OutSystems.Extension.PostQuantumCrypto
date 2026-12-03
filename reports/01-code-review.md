# Stage 1: Code Review, OutSystems.Extension.PQC

Date: 2026-12-03
Scope: everything under `OutSystems.PQC/`, `OutSystems.PQC.UnitTests/`, and `.github/workflows/`, checked against the root `README.md`. No source files were changed.

## Verification performed

| Check | Result |
|---|---|
| `dotnet build OutSystems.PQC.sln -c Release` | Succeeded, 0 warnings, 0 errors |
| `dotnet test` | **94/94 passed** (about 5 s) |
| Coverage (coverlet) | **95.3 % lines, 93.0 % branches** (lowest: Aead 84 % lines / 50 % branches, SlhDsaEngine 83 %) |
| `dotnet list package --vulnerable --include-transitive` | No vulnerable packages in either project |
| Combiner checked against README, using an independent implementation (BC ML-KEM decaps + BC X25519/X448 + .NET `HKDF.DeriveKey`) | **Matches exactly for both levels.** `dk.GetPublicKeyEncoded()` equals the published `ek` for both levels |
| FIPS 203 ek modulus check (coefficient >= q) | Rejected (`ArgumentException`) |
| FIPS 203 dk hash check (H(ek) or ek inside dk corrupted) | Rejected (`ArgumentException`, SecretKey) |
| ML-DSA half stripped from a hybrid signature, re-headered as pure MLDSA65 | Does **not** verify over M. It verifies only over the label-prefixed M', as designed |
| Pure signature relabelled as hybrid | Rejected on length before any crypto runs |
| ML-DSA (hybrid and pure) and SLH-DSA signing are randomized | Confirmed: two signatures of the same message differ |
| All-zero X25519/X448 ephemeral key in an envelope | Reported as the fixed "Decryption failed" `CryptographicException` |
| Context of 256 UTF-8 bytes (multi-byte characters) / 255 bytes | Rejected / accepted |
| Concurrency stress: 400 mixed KEM+AEAD+sign/verify operations, 16 threads, shared `PQC` instance | 0 failures |
| Largest plaintext `Hybrid_Encrypt` accepts | 2,748,815 bytes |
| Embedded icon resource name | `OutSystems.PQC.resources.PQC_icon.png` (matches `IconResourceName`) |

The probes ran from a separate harness in the session scratchpad and did not touch the repository.

## Crypto correctness summary

- **KEM combiner** (`Internal/HybridKem.cs:200-223`): the code matches the README. IKM = ss_M || ss_X. info = label || 0x00 || ct_M || epk || PK_R, where PK_R includes its header. HKDF-SHA256 uses an empty salt and L = 32. Every field has a fixed length per level, and the label is NUL-terminated, so the encoding is unambiguous. It is X-Wing-style and stays robust if either component breaks. Rebuilding the public key from the secret key is correct for both levels: ML-KEM ek comes from the FIPS 203 dk, and the X25519/X448 public key is recomputed from the private key.
- **AEAD** (`PQC.cs:98-119`, `Internal/Aead.cs`): every envelope gets a fresh KEM key and a random 96-bit nonce, so a nonce can never repeat under the same key (see M1 for the one exception). AAD = 3-byte header || AD. The KEM ciphertext is not in the AAD, but it is bound through K. BouncyCastle compares the GCM tag in constant time. On a tag failure the plaintext buffer is cleared.
- **Hybrid signatures** (`Internal/HybridSigner.cs`): M' = label || 0x00 || len(ctx) || ctx || M. Both halves sign M'. ML-DSA also receives ctx as the FIPS 204 context. Both halves are evaluated before the results are combined, with no short-circuit. Stripping a half, swapping halves, or relabelling a signature between pure and hybrid is all blocked, either by the exact-length header checks or by the domain label. There are no hand-written secret comparisons, so no constant-time compare is missing.
- **BouncyCastle API usage**: correct. `MLDsaSigner(deterministic:false)` and `SlhDsaSigner(deterministic:false)` both use `ParametersWithContext(ParametersWithRandom(sk, rng), ctx)`, wrapped in the order BC expects. Ed448 is used in pure mode with an empty context. A shared-secret result of all zeros is rejected by BC's `GenerateSecret`.
- **Header and length validation** (`Internal/Format.cs:190-249`): version, algorithm id, object type, family and exact length are all checked before any slicing. Envelopes get a minimum-length check instead. Key and object levels are cross-checked by `EnsureSameAlgorithm`.

---

## Findings

### CRITICAL
None.

### HIGH
None.

### MEDIUM

**M1. The process-wide `SecureRandom` is a SHA-256 `DigestRandomGenerator` seeded once. It is not the OS CSPRNG, and it is unsafe if the process is snapshotted and restored.**
`OutSystems.PQC/Internal/Rng.cs:6-11`
- What I found: `new SecureRandom()` in BC 2.7 builds a `DigestRandomGenerator` (confirmed by reflection). It takes about 64 bytes of OS entropy once and never reseeds. The XML comment says it is "backed by the OS CSPRNG via RandomNumberGenerator", which is wrong. Every call also goes through a single `lock`.
- How it fails: ODC external logic runs on AWS Lambda. If the execution environment is ever snapshotted after `Rng` has been initialized and then restored into several instances (Lambda SnapStart, Firecracker snapshot/clone, or a warm-pool clone), each clone produces the **same random stream**. The results would be duplicate KEM and signing key pairs across callers, identical X25519 ephemeral keys and ML-KEM coins (so the same K) together with identical GCM nonces (so GCM nonce reuse, plaintext XOR leakage, and recovery of the authentication key), and repeated hedging randomness. The chance of this happening is low and depends on the platform, but it would be catastrophic, and the fix is one line.
- Fix: `public static readonly SecureRandom Instance = new SecureRandom(new CryptoApiRandomGenerator());`. Each call then goes to `RandomNumberGenerator` (getrandom), which keeps no user-space state, needs no lock and is safe across snapshots. Correct the XML comment. README line 299 ("seeded from the OS CSPRNG") should then say "backed by".

**M2. No known-answer or wire-format regression tests for the combiner, hybrid message or envelope layout.**
`OutSystems.PQC.UnitTests/PQC.Kem.Tests.cs`, `PQC.Sign.Tests.cs`
- What I found: every test is a round trip, and a round trip passes as long as encapsulation and decapsulation, or sign and verify, change together. If someone refactors `Combine` or `BuildHybridMessage` (reorders the info fields, drops PK_R, changes the label or the len(ctx) byte), all 94 tests still pass. Every stored envelope and signature would then stop decrypting or verifying, and the binding properties the README promises would silently weaken. I checked the combiner by hand during this review, but nothing in the suite locks that result in.
- Fix: (a) add a test that recomputes K from the README spec, using BC primitives plus `System.Security.Cryptography.HKDF`, for both levels (the harness used in this review does exactly this). (b) Add frozen vectors: a checked-in key pair plus ciphertext or envelope that must decrypt, and a hybrid signature that must verify, so format drift fails CI. (c) Add a test showing that the ML-DSA half re-wrapped as a pure MLDSA65 signature fails over M.

### LOW

**L1. `Kem_Decapsulate` throws on a low-order ephemeral key, but the README says decapsulation never fails.**
`OutSystems.PQC/Internal/HybridKem.cs:173-176` vs `README.md:100` and `README.md:291`
- How it fails: a tampered ciphertext whose X25519/X448 part is a low-order point (for example all zeros) produces `ArgumentException("Ciphertext is malformed...")` instead of a different secret. A caller who builds on the documented "never fails" behaviour gets an unhandled exception. `Hybrid_Decrypt` handles this case correctly. Rejecting the point is the right security behaviour.
- Fix: keep the behaviour and document it: "a malformed ECDH ephemeral key throws `ArgumentException`". Add a test.

**L2. Secrets are not cleared on exception paths.**
`OutSystems.PQC/Internal/HybridKem.cs:205-222` (`ikm` is cleared only on success), `HybridKem.cs:186-192` (`ssM`/`ssX` are not cleared if `Decapsulate`/`Combine` throws), `HybridKem.cs:153-176` (`ssX` is left allocated when `GenerateSecret` throws).
- How it fails: an exception leaves IKM or partial shared secrets on the managed heap until GC. The impact is small, because the README only promises "best effort", and BC key objects, `KeyParameter` and the HKDF/HMAC state keep their own copies anyway.
- Fix: wrap these in `try/finally { CryptographicOperations.ZeroMemory(...) }`. Prefer `CryptographicOperations.ZeroMemory` over `Array.Clear` throughout, because it is guaranteed not to be optimized away.

**L3. The payload limit assumes ODC counts raw bytes.**
`OutSystems.PQC/PQC.cs:16, 89-96`, `README.md:292, 318`
- How it fails: if ODC carries Binary Data as Base64 or JSON and enforces the 5.5 MB limit on that encoded form, a plaintext of about 2.7 MB (raw total about 5.5 MB, encoded about 7.3 MB) passes this check but fails in the platform with an opaque error instead of the clear `ArgumentException`.
- Fix: measure the real limit on ODC with a binary search, like the one done here for the library-side limit (2,748,815 bytes), and set `MaxPayloadBytes` from that measurement.

**L4. `Benchmark` is a 60-second CPU job that any consuming app can call.**
`OutSystems.PQC/IPQC.cs:307-317`, `Internal/BenchmarkRunner.cs:23`
- How it fails: if a consumer exposes it through a public screen or API, repeated calls tie up external-logic capacity for that app or tenant.
- Fix: add a README note to call it only from role-restricted admin logic. Optionally lower the default budget (for example to 30 s).

**L5. `generate_upload_package.ps1` changes the user's PowerShell execution policy permanently.**
`OutSystems.PQC/generate_upload_package.ps1:1`
- How it fails: `Set-ExecutionPolicy -Scope CurrentUser Unrestricted` leaves the developer's machine more permissive after the script ends. The zip also goes to `OutSystems.PQC/PQC_Asset.zip`, while the README's bash path writes `../PQC_Asset.zip`.
- Fix: use `-Scope Process Bypass` or remove the line. Use one output path in both.

**L6. CI and supply-chain hygiene.**
`.github/workflows/test.yml:45-49`, `.github/workflows/release.yml:45, 77`
- What I found: third-party actions (`irongut/CodeCoverageSummary@v1.3.0`, `softprops/action-gh-release@v2`) are pinned to tags that can move, and the release job runs with `contents: write`. There is no coverage threshold (`fail_below_min: false`, no `thresholds`).
- Fix: pin the actions to commit SHAs and add a coverage gate, for example `thresholds: '80 90'` with `fail_below_min: true`.

**L7. Documentation inconsistencies.**
- `README.md:1`: the badges contain a literal `{GitHubOwner}` placeholder.
- `IPQC.cs:252` says SLH-DSA "s" signing takes "0.5-2 s", while the README says "about 0.4–1 s".
- `BenchmarkResult.cs:15`: the XML example says "SLH-DSA SHA2_128s", but the emitted name is `SLHDSA_SHA2_128s`.
- Fix: make them consistent.

### Suggestions

- **S1.** `HybridSigner.BuildHybridMessage` (`HybridSigner.cs:151-162`) copies the whole message, up to about 5 MB, a second time. Instead, call `BlockUpdate` on each signer with the prefix and then with the message.
- **S2.** `HybridKem/HybridSigner/SlhDsaEngine.GenerateKeyPair` do not check that `GetEncoded()` lengths equal `spec.PqSecretKeyLength` and the other spec lengths. If a future BC upgrade switches the default private-key encoding to seed-only, the library would issue keys that its own `Parse` rejects. Add a cheap assertion that throws `InvalidOperationException`. Tests would catch this today, but a runtime guard is safer.
- **S3.** Consider a v2 format that stores ML-KEM and ML-DSA secret keys as their FIPS seeds (64 and 32 bytes), as recommended by the IETF LAMPS drafts. Keys would be smaller and their consistency guaranteed, and the existing header leaves room for this.
- **S4.** Normalize `Context` to Unicode NFC before UTF-8 encoding (`Format.cs:277-290`). Otherwise "é" typed as one precomposed character and as "e" plus a combining accent gives different contexts, and verification fails across systems.
- **S5.** Add tests for: concurrent use of one shared `PQC` instance; X448-level envelope tampering; the low-order ephemeral key in `Kem_Decapsulate`; a 255- versus 256-byte multi-byte context; the exact payload-limit boundary; and `Aead.Decrypt` branches (currently 50 % branch coverage).
- **S6.** `Kem_Encapsulate`/`Hybrid_Encrypt` build the ciphertext body and then copy it into the final buffer. Encapsulating straight into the output array (`PQC.cs:49-51, 101-105`) saves one allocation and copy.
- **S7.** Set `<Version>` in `OutSystems.PQC.csproj` from the release tag so the assembly version matches the uploaded package.

---

## ODC constraints

- **Stateless and thread-safe:** yes. All BC objects are created per call. The only shared state is the read-only algorithm table and `Rng`, which locks internally (see M1). The 16-thread stress run had 0 failures.
- **OSInterface / OSAction / OSStructure mapping:** correct. There is one `[OSInterface]` with an existing icon resource and a public parameterless implementation class. `byte[]` maps to Binary Data, `string` to Text, `bool` to Boolean, and `List<BenchmarkResult>` to a structure list. `BenchmarkResult` uses fields with explicit `Length` and `Decimals`.
- **Payload:** enforced in `Hybrid_Encrypt` (see L3). The other actions are bounded by their input sizes.
- **Time:** the slowest single action is SLH-DSA 256s/256f signing, which takes seconds, well under 95 s. The benchmark budget is 60 s, with overrun limited to one in-flight operation. Rows are skipped monotonically, so the `rsa!` dereferences are safe.
- **Error hygiene:** messages never echo secret content. Envelope authentication failures share one fixed message with no inner exception.

## Score

| Area | Weight | Score |
|---|---|---|
| Crypto correctness (combiner, AEAD, signatures, BC usage, validation) | 35 % | 96 |
| Security hygiene (RNG, zeroization, error leakage) | 20 % | 82 |
| ODC constraints (statelessness, mapping, limits) | 15 % | 92 |
| Tests and coverage | 15 % | 85 |
| Code quality and maintainability | 10 % | 93 |
| Docs and CI | 5 % | 80 |
| **Overall** | | **90 %** |

## Gate verdict

**PROCEED.** There are 0 CRITICAL and 0 HIGH findings, and the score is 90 %, above the 85 % pause threshold.

Before release I recommend fixing M1, the one-line `CryptoApiRandomGenerator` change, and adding the known-answer and format tests from M2. Neither one blocks the gate.
