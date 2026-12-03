# Stage 2: Security Audit, OutSystems.Extension.PQC

Date: 2026-12-03 · Auditor: security-auditor (read-only) · Baseline: reports/01-code-review.md (90 %, PROCEED; its M1 RNG fix is confirmed in `Internal/Rng.cs:14`).

## Summary

| Severity | Count | IDs |
|---|---|---|
| CRITICAL | 0 | |
| HIGH | 0 | |
| MEDIUM | 5 new + 1 carried over | SA-M1 to SA-M5, CR-M2 |
| LOW | 8 | SA-L1 to SA-L8 |

**Compliance score: 88 %.** **Verdict: CONDITIONAL PROCEED.** There is no STOP condition, but the score is below the 90 % gate, so a short documentation, CI and hardening fix cycle is recommended.

The cryptographic core is sound:
- no hardcoded secrets, no logging, and no secret material in statics;
- `Hybrid_Decrypt` has no error oracle that depends on secret data;
- the runtime dependencies are only BouncyCastle.Cryptography 2.7.0 (MIT) and OutSystems.ExternalLibraries.SDK 1.7.0 (BSD-3), with no transitive packages;
- the vulnerability scan is clean.

## MEDIUM

### SA-M1. Docs do not say that `Hybrid_Encrypt` is anonymous
Where: `README.md:102-124, 296-308, 312-316`, `IPQC.cs:97-99`
- **Problem:** a successful decrypt proves nothing about who sent the data, because anyone with the public key can create a valid envelope. In the same way, `Verify` is only meaningful against a pinned or pre-registered public key.
- **Fix:** document sender authentication: sign with `Sign`, verify against a pinned key, and bind the sender and key id into AssociatedData and the signature Context. Repeat this in the OSAction descriptions.

### SA-M2. Guidance on storing and rotating secret keys is too thin
Where: `README.md:298, 312-317`, `IPQC.cs:40, 161, 240`; the format has no key id
- **Storage:** no concrete at-rest pattern, and the size limit of ODC Secret settings is unverified (a Base64 secret key is about 3.3 to 6.6 KB).
- **Rotation:** no rotation, versioning or compromise guidance.
- **Server-only:** no warning that keys must stay in server actions.
- **Fix:**
  - one concrete storage pattern;
  - a key-rotation section: KeyId stored with each envelope and bound into AssociatedData; old keys kept decrypt-only until data is re-encrypted; cryptoperiods;
  - a server-only rule;
  - optionally a `Kem_GetKeyId` action.

### SA-M3. Docs do not say the module is not FIPS 140-3 validated
Where: `README.md:4, 343`, `IPQC.cs:7, 16`
- **Problem:** BouncyCastle.Cryptography is the non-FIPS distribution, and X25519, X448 and Ed448 are not approved schemes.
- **Fix:** add a compliance note. The library implements FIPS 203/204/205 algorithms and follows the SP 800-227 and SP 800-56C Rev 2 combiner (Z' = Z ‖ T, with the ML-KEM secret first). It is not a validated module.

### SA-M4. Release integrity and CI supply chain
Where: `release.yml`, `test.yml:44`, `.csproj`, `generate_upload_package.ps1`
- **Problems:**
  - third-party actions pinned to tags while the job has `contents: write`;
  - no NuGet lock file and no Dependabot;
  - no SHA256SUMS, SBOM or provenance for the release zip;
  - the local script publishes without running tests or cleaning first;
  - the tag name is interpolated straight into `run:` scripts.
- **Fix:**
  - pin actions to commit SHAs and isolate `contents: write` in its own job;
  - `RestorePackagesWithLockFile` plus `--locked-mode`;
  - `dependabot.yml`;
  - SHA256SUMS, SBOM and provenance for the release zip;
  - pass the tag through `env:`;
  - make the local script test and publish into a clean directory.

### SA-M5. `Benchmark` ships as a production action that burns up to 60 s of CPU per call
Where: `IPQC.cs:307-317`, `PQC.cs:286-290`, `BenchmarkRunner.cs`
- **Fix (one or more):**
  - (a) move it to a separate diagnostics library;
  - (b) lower the budget to 20-30 s and add a per-instance throttle;
  - (c) document it as admin-only.

### CR-M2 (carried over). No known-answer or frozen wire-format tests
This is also a compliance-evidence gap: nothing shows that the primitives and the combiner match their specifications.

## LOW

- **SA-L1.** `Format.cs:205, 209, 213`: parse errors echo header byte values, which leaks one byte of a wrongly supplied secret. Drop the values.
- **SA-L2.** `Format.cs:173, 292`: the caller's Level/Variant text is reflected into exception messages, which allows log forging. Sanitize it or don't echo it.
- **SA-L3.** The PDB ships in the package, and stack traces expose build paths. Use `ContinuousIntegrationBuild`/`PathMap`, and embedded or no debug info.
- **SA-L4.** The zip has no LICENSE or THIRD-PARTY-NOTICES (BouncyCastle MIT, OutSystems SDK BSD-3).
- **SA-L5.** Zeroization is incomplete. Use `CryptographicOperations.ZeroMemory` in try/finally (Stage 1 L2).
- **SA-L6.** The distinguishable low-order ECDH error in `Kem_Decapsulate` is public-data only, so it is not an oracle. Document it (Stage 1 L1).
- **SA-L7.** Slow SLH-DSA operations amplify CPU use if exposed to untrusted callers. Document rate limiting and authentication, and fix the timing inconsistency between the IPQC description and the README.
- **SA-L8.** The README does not say that AssociatedData is not stored in the envelope and must be rebuilt byte for byte. It also does not mention replay: envelopes and signatures carry no freshness.
- **Confirmed from Stage 1:**
  - L3: payload limit, raw vs Base64;
  - L5: `Set-ExecutionPolicy -Scope CurrentUser Unrestricted`;
  - L7: documentation inconsistencies and the `{GitHubOwner}` placeholder.

## Positive findings

- **Decryption:** no oracle on secret data; one fixed error message; constant-time GCM tag check; the plaintext buffer is cleared when the tag fails.
- **Timing:** constant-time EdDSA and ECDH in BouncyCastle; ML-KEM implicit rejection.
- **Lambda:** stateless, snapshot-safe RNG, no environment, IAM, network or /tmp dependencies, thread-safe.
- **Input validation:** complete and done before any crypto; context capped at 255 bytes; payload limit enforced; Benchmark iterations clamped.

## Compliance score

| Area | Weight | Score |
|---|---|---|
| Secrets handling | 20 % | 95 |
| Cryptographic alignment (FIPS 203/204/205, SP 800-227, 800-56C, 800-38D) | 20 % | 90 |
| Input validation and attack surface | 15 % | 90 |
| Error handling and log hygiene | 10 % | 90 |
| Dependency hygiene and licensing | 10 % | 85 |
| CI/CD and release integrity | 10 % | 70 |
| Developer guidance | 10 % | 72 |
| Lambda runtime hygiene | 5 % | 95 |
| **Overall** | | **88 %** |

## Recommended fix cycle

1. **README additions:** SA-M1, SA-M2, SA-M3 and SA-L8.
2. **Benchmark hardening:** SA-M5.
3. **CI and supply chain:** SA-M4.
4. **Error messages:** SA-L1 and SA-L2.
5. **Follow-ups:**
   - CR-M2 (KATs);
   - SA-L3, SA-L4, SA-L5;
   - Stage 1 L3, L5 and L7.
