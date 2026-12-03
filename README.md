# OutSystems.Extension.PostQuantumCrypto

ODC External Library **PostQuantumCrypto**: post-quantum hybrid key exchange, encryption and signatures (NIST FIPS 203/204/205).
It exposes hybrid ML-KEM + ECDH key encapsulation, envelope encryption (hybrid KEM + AES-256-GCM), hybrid and pure
ML-DSA signatures, and SLH-DSA hash-based signatures as ODC Server Actions. All cryptography is done by
[BouncyCastle.Cryptography 2.7.0](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0), which is pure
managed C#, so the library does not depend on the OpenSSL version in the ODC Linux container. The .NET 10 `MLKem`/`MLDsa` classes are not used.

Hybrid is the default because recent cryptanalysis has lowered long-term confidence in structured lattices.
With a hybrid scheme, an attacker has to break both the post-quantum algorithm and the classical one, the same approach used by hybrid TLS key exchange and RFC 9980 (Post-Quantum Cryptography in OpenPGP), which is the model for this library's hybrid design.

> **Before you use it in production, read [Security guidance](#security-guidance)** (sender authentication, key storage,
> key rotation, associated data, replay, CPU cost) and [Compliance](#compliance). In short: encryption is anonymous,
> secret keys live only in server actions, and this is **not** a FIPS 140-3 validated module.

---

## Libraries used

Everything the package depends on, with versions pinned in `packages.lock.json` (restored with `--locked-mode` in CI):

**Shipped in `PostQuantumCrypto_Asset.zip` (runtime):**

| Library | Version | Licence | Used for |
|---|---|---|---|
| [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0) | 2.7.0 | MIT | All cryptography: ML-KEM, ML-DSA, SLH-DSA, X25519/X448, Ed25519/Ed448, HKDF-SHA256, AES-256-GCM, RSA-2048 (Benchmark baseline only) |
| [OutSystems.ExternalLibraries.SDK](https://www.nuget.org/packages/OutSystems.ExternalLibraries.SDK/1.7.0) | 1.7.0 | BSD-3-Clause | The `[OSInterface]`, `[OSAction]`, `[OSParameter]` and `[OSStructure]` attributes that turn the C# interface into ODC server actions |
| .NET runtime (provided by ODC) | 10.0 | MIT | Base class library: `RandomNumberGenerator` (OS randomness for BouncyCastle's `SecureRandom`), `CryptographicOperations.ZeroMemory` |

There are no transitive packages. Licence texts ship in the zip as `THIRD-PARTY-NOTICES.txt`.

**Build and test only (not shipped):**

| Library | Version | Licence | Used for |
|---|---|---|---|
| .NET SDK | 10.0.404 (pinned in `global.json`) | MIT | Build, test and publish |
| xunit | 2.9.3 | Apache-2.0 | Unit tests |
| xunit.runner.visualstudio | 3.1.5 | Apache-2.0 | Test runner |
| Microsoft.NET.Test.Sdk | 18.0.1 | MIT | Test host |
| coverlet.collector | 6.0.4 | MIT | Code coverage (`coverage.cobertura.xml`, checked by `.github/scripts/coverage_gate.py`) |

---

## Contents

- [Libraries used](#libraries-used)
- [Algorithms and levels](#algorithms-and-levels)
- [Actions](#actions)
- [Structures](#structures)
- [Binary formats](#binary-formats)
- [KEM combiner (exact definition)](#kem-combiner-exact-definition)
- [Hybrid signature construction](#hybrid-signature-construction)
- [Sizes](#sizes)
- [Errors](#errors)
- [Security notes](#security-notes)
- [Security guidance](#security-guidance)
- [Compliance](#compliance)
- [Usage notes](#usage-notes)
- [Installation](#installation)
- [Telemetry](#telemetry)
- [Constraints](#constraints)
- [Build, test, package](#build-test-package)
- [Supply chain and release integrity](#supply-chain-and-release-integrity)
- [Technical details](#technical-details)

---

## Algorithms and levels

| Family | Level / Variant | Components | Notes |
|--------|-----------------|------------|-------|
| KEM | **`MLKEM768_X25519`** (default) | ML-KEM-768 + X25519 | NIST category 3 PQ + ~128-bit classical |
| KEM | `MLKEM1024_X448` | ML-KEM-1024 + X448 | NIST category 5 PQ + ~224-bit classical |
| Sign | **`MLDSA65_ED25519`** (default) | ML-DSA-65 + Ed25519 | hybrid, both must verify |
| Sign | `MLDSA87_ED448` | ML-DSA-87 + Ed448 | hybrid, both must verify |
| Sign | `MLDSA65` | ML-DSA-65 | pure FIPS 204 |
| Sign | `MLDSA87` | ML-DSA-87 | pure FIPS 204 |
| SLH-DSA | **`SHA2_128s`** (default) | SLH-DSA-SHA2-128s | small signature, slow signing |
| SLH-DSA | `SHA2_128f` | SLH-DSA-SHA2-128f | fast signing, large signature |
| SLH-DSA | `SHA2_192s` | SLH-DSA-SHA2-192s | |
| SLH-DSA | `SHA2_256s` | SLH-DSA-SHA2-256s | |
| SLH-DSA | `SHAKE_128s` | SLH-DSA-SHAKE-128s | |
| SLH-DSA | `SHAKE_256f` | SLH-DSA-SHAKE-256f | largest signature (~49 KB) |

Level names are case-insensitive. An empty `Level`/`Variant` selects the default.

## Actions

All binary inputs and outputs are ODC **Binary Data**. Use the built-in `BinaryDataToBase64` / `Base64ToBinaryData` functions when you need text.

### Kem_GenerateKeyPair

Generates a hybrid KEM key pair.

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | Level | Text | `MLKEM768_X25519` (default if empty) or `MLKEM1024_X448` |
| Output | PublicKey | Binary Data | Self-describing public key (safe to share) |
| Output | SecretKey | Binary Data | Self-describing secret key. Server actions only; see [Key storage](#key-storage) |

### Kem_Encapsulate

Creates a fresh 32-byte shared secret for the owner of `PublicKey`.

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | PublicKey | Binary Data | Recipient KEM public key (level inferred from header) |
| Output | Ciphertext | Binary Data | KEM ciphertext to send to the recipient |
| Output | SharedSecret | Binary Data | 32-byte shared secret |

### Kem_Decapsulate

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | SecretKey | Binary Data | KEM secret key |
| Input | Ciphertext | Binary Data | Ciphertext from `Kem_Encapsulate` |
| Output | SharedSecret | Binary Data | 32-byte shared secret |

A wrong key or a modified ML-KEM ciphertext returns a different, random-looking secret: ML-KEM uses implicit rejection, so in that case decapsulation does not fail. Use an AEAD over the secret, or `Hybrid_Encrypt`, to detect tampering.

One case does throw: if the X25519/X448 ephemeral public key inside the ciphertext is a low-order point (for example all zeros), the ECDH step is rejected and `Kem_Decapsulate` throws `ArgumentException` (`ParamName = "Ciphertext"`, "the ECDH ephemeral public key is invalid"). This depends only on public data, so it is not an oracle on the secret key. `Hybrid_Decrypt` reports the same case as its normal "Decryption failed" error.

### Hybrid_Encrypt

Envelope encryption: hybrid KEM, then a combined 32-byte key, then AES-256-GCM (random 12-byte nonce, 16-byte tag).

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | RecipientPublicKey | Binary Data | Recipient KEM public key |
| Input | Plaintext | Binary Data | Data to encrypt (may be empty) |
| Input | AssociatedData | Binary Data | Optional. Authenticated but not encrypted, and must be identical at decryption |
| Output | Envelope | Binary Data | `header \| KEM ciphertext \| nonce \| ciphertext+tag` |

**`Hybrid_Encrypt` is anonymous.** Anyone who has the recipient's public key can create a valid envelope, so the
envelope says nothing about who created it. If the recipient must know the sender, add a signature: see
[Sender authentication](#sender-authentication).

`AssociatedData` is **not stored in the envelope**. The decrypting side must rebuild exactly the same bytes; see
[Associated data layout](#associated-data-layout).

### Hybrid_Decrypt

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | SecretKey | Binary Data | Recipient KEM secret key |
| Input | Envelope | Binary Data | Envelope from `Hybrid_Encrypt` |
| Input | AssociatedData | Binary Data | Same associated data as at encryption (empty if none) |
| Output | Plaintext | Binary Data | Decrypted data |

If the key is wrong, any byte of the KEM ciphertext, nonce, ciphertext or tag was changed, or the associated data differs, it throws one fixed message:
`Decryption failed: authentication failed. The secret key is wrong, the envelope was modified, or the associated data does not match.`
The message does not say which check failed.

**A successful decrypt proves integrity, not origin:** the envelope was not modified and was made for this key, but it
could have been made by anyone holding the public key. Verify a signature against a pinned sender key when origin matters.

### Sign_GenerateKeyPair

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | Level | Text | `MLDSA65_ED25519` (default), `MLDSA87_ED448`, `MLDSA65`, `MLDSA87` |
| Output | PublicKey | Binary Data | Verification key |
| Output | SecretKey | Binary Data | Signing key |

### Sign

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | SecretKey | Binary Data | Signing key (level inferred from header) |
| Input | Message | Binary Data | Message to sign |
| Input | Context | Text | Optional FIPS 204 context string (max 255 UTF-8 bytes) |
| Output | Signature | Binary Data | Self-describing signature |

### Verify

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | PublicKey | Binary Data | Verification key |
| Input | Message | Binary Data | Signed message |
| Input | Signature | Binary Data | Signature from `Sign` |
| Input | Context | Text | Context used when signing (empty if none) |
| Output | IsValid | Boolean | True only if valid. For hybrid levels, **both** halves must verify |

An invalid signature returns `False`; it does not throw. The action throws only when the input is malformed: wrong length, wrong header, a key or signature of the wrong type, or a level mismatch between the key and the signature.

**Verify only against a pinned or pre-registered public key** (looked up in your own registry by sender id and key
id), never against a public key supplied in the same request as the signature: an attacker can always produce a
valid signature under a key they generated themselves.

### SlhDsa_GenerateKeyPair / SlhDsa_Sign / SlhDsa_Verify

These work the same way as the ML-DSA actions, with `Variant` (`SHA2_128s` default, `SHA2_128f`, `SHA2_192s`, `SHA2_256s`,
`SHAKE_128s`, `SHAKE_256f`) and an optional FIPS 205 context. SLH-DSA is hash-based and does not rely on lattice
assumptions, so it suits long-lived signatures such as archives, firmware and root keys. Signing with an "s" variant takes about
0.4–1 s per signature on a laptop in managed code, and is slower on ODC; "f" variants sign in about 20–60 ms but produce much
larger signatures. Because signing is CPU-heavy, authenticate and rate-limit any endpoint that triggers it
(see [CPU cost and rate limiting](#cpu-cost-and-rate-limiting)).

### Benchmark

> **Admin-only diagnostic.** Call `Benchmark` only from role-restricted server logic (for example an action that first
> checks an administrator role). Never call it from a screen, an anonymous flow, or an exposed REST API or Service Action.

| Direction | Parameter | Type | Description |
|-----------|-----------|------|-------------|
| Input | Iterations | Integer | Per operation. Default 20 if 0 or negative, max 200. SLH-DSA is capped at 3 and RSA key generation at 5 |
| Output | Results | BenchmarkResult List | 41 rows |

Covered operations:
- keygen, encaps and decaps for both KEM levels
- keygen, sign and verify for all four ML-DSA levels
- the RSA-2048 baseline: keygen, encrypt and decrypt (OAEP-SHA256), sign and verify (PSS-SHA256)
- keygen, sign and verify for all six SLH-DSA variants

Each fast operation gets one untimed warm-up call. The whole run has a hard **25 s budget**, well under ODC's 95 s limit. Once the budget is used up, the current row stops after the iteration in progress (warm-up plus at least one timed iteration always complete for a started row), and every later row is returned with `Skipped = True`. The slowest rows (SLH-DSA) run last.

**Throttle:** each runtime instance refuses a new run that starts within **60 s** of the previous run's start, with
`InvalidOperationException` ("Benchmark refused: a run started less than 60 s ago on this instance. Try again in about N s. ...").
The throttle is per instance: several concurrent ODC instances can each run one benchmark, so it limits damage but
does not replace restricting who can call the action.

## Structures

### BenchmarkResult

Timing statistics for one operation of one algorithm (output of `Benchmark`, always 41 rows). This is the only structure in the library.

| Field | Type | Description |
|-------|------|-------------|
| Operation | Text | `KeyGen`, `Encapsulate`, `Decapsulate`, `Sign`, `Verify`, `Encrypt`, `Decrypt` |
| Algorithm | Text | Level name (e.g. `MLKEM768_X25519`, `MLDSA87`, `SLHDSA_SHA2_128s`, `RSA-2048`, `RSA-2048 OAEP-SHA256`, `RSA-2048 PSS-SHA256`) |
| AverageMs | Decimal | Average duration (ms, 4 decimals) |
| MinMs | Decimal | Fastest iteration (ms) |
| MaxMs | Decimal | Slowest iteration (ms) |
| OutputSizeBytes | Integer | Main output size: public key (KeyGen; RSA-2048 reports the 256-byte modulus), ciphertext (Encapsulate/Encrypt), shared secret / plaintext (Decapsulate/Decrypt), signature (Sign/Verify) |
| Iterations | Integer | Iterations actually measured |
| Skipped | Boolean | True if the row was not run because the time budget was exhausted |

## Binary formats

Every key, ciphertext, envelope and signature begins with a 3-byte header:

| Byte | Meaning | Values |
|------|---------|--------|
| 0 | Format version | `0x01` |
| 1 | Algorithm id | `0x01` MLKEM768_X25519, `0x02` MLKEM1024_X448, `0x11` MLDSA65_ED25519, `0x12` MLDSA87_ED448, `0x13` MLDSA65, `0x14` MLDSA87, `0x21` SHA2_128s, `0x22` SHA2_128f, `0x23` SHA2_192s, `0x24` SHA2_256s, `0x25` SHAKE_128s, `0x26` SHAKE_256f |
| 2 | Object type | `0x01` public key, `0x02` secret key, `0x03` KEM ciphertext, `0x04` envelope, `0x05` signature |

Bodies (all raw encodings are the standard FIPS / RFC 7748 / RFC 8032 byte encodings, concatenated in this order):

| Object | Layout |
|--------|--------|
| KEM public key | `hdr \| ML-KEM ek \| X25519/X448 public key` |
| KEM secret key | `hdr \| ML-KEM dk (FIPS 203 expanded) \| X25519/X448 private key` |
| KEM ciphertext | `hdr \| ML-KEM ct \| ECDH ephemeral public key` |
| Envelope | `hdr \| ML-KEM ct \| ECDH ephemeral public key \| nonce (12) \| AES-GCM ciphertext \| tag (16)` |
| ML-DSA public key | `hdr \| ML-DSA pk \| [Ed25519/Ed448 public key]` |
| ML-DSA secret key | `hdr \| ML-DSA sk (FIPS 204 expanded) \| [Ed25519/Ed448 private key]` |
| ML-DSA signature | `hdr \| ML-DSA signature \| [Ed25519/Ed448 signature]` |
| SLH-DSA pk / sk / sig | `hdr \| FIPS 205 pk / sk / signature` |

Every action checks the version, algorithm id, object type, family and exact length (minimum length for envelopes) before doing any cryptography. Passing a public key as a secret key, a KEM key to `Sign`, or a 768 ciphertext to a 1024 key fails with a clear `ArgumentException`.

The ML-KEM public key is not stored in the hybrid KEM secret key, because it is already inside the FIPS 203 `dk`. The X25519/X448 public key is recomputed from the private key.

## KEM combiner (exact definition)

```
label  = ASCII("OutSystems.PQC.v1/" || Level)          e.g. "OutSystems.PQC.v1/MLKEM768_X25519"

ss_M   = ML-KEM.Decaps(dk, ct_M)                        32 bytes
ss_X   = X25519(sk_R, epk) | X448(sk_R, epk)            32 | 56 bytes (all-zero result rejected)
PK_R   = full encoded recipient public key, header included (hdr | ek | pk_X)

IKM    = ss_M || ss_X
info   = label || 0x00 || ct_M || epk || PK_R
K      = HKDF-SHA256(salt = empty (32 zero bytes), IKM, info, L = 32)     (RFC 5869)
```

The `"OutSystems.PQC.v1/"` label (used here and in the hybrid signature below) intentionally keeps the library's original identifier after the rename to PostQuantumCrypto: it is a wire-format protocol constant, and changing it would break existing ciphertexts, signatures and the frozen test vectors.

Every field has a fixed length for a given level, so the concatenation is unambiguous. The combiner binds:
- both shared secrets
- the ML-KEM ciphertext
- the ECDH ephemeral public key
- the recipient's complete hybrid public key, including the algorithm id
- a domain-separation label that carries the level name

`K` is the `SharedSecret` returned by `Kem_Encapsulate` and `Kem_Decapsulate`, and it is the AES-256-GCM key for envelopes.

**Envelope AEAD:** AES-256-GCM with key `K`, a random 96-bit nonce, a 128-bit tag, and
`AAD = envelope header (3 bytes) || AssociatedData`.

These definitions are locked by tests: `PostQuantumCrypto.KnownAnswer.Tests.cs` recomputes `K`, decrypts envelopes and verifies both
hybrid signature halves from this specification using BouncyCastle primitives plus .NET `HKDF`/`AesGcm` directly, and
checks that frozen vectors (`FrozenVectors.cs`: a key pair, KEM ciphertext, envelope and signatures generated with
format version 1) still decrypt and verify.

## Hybrid signature construction

- **Pure levels (`MLDSA65`, `MLDSA87`):** standard FIPS 204 `ML-DSA.Sign(sk, M, ctx)` in hedged (randomized) mode. The signatures interoperate with any FIPS 204 implementation.
- **Hybrid levels:**
  ```
  M'   = ASCII("OutSystems.PQC.v1/" || Level) || 0x00 || len(ctx) (1 byte) || ctx || M
  sig  = ML-DSA.Sign(sk_pq, M', ctx) || EdDSA.Sign(sk_ed, M')      (Ed25519 pure / Ed448 with empty context)
  ```
  `Verify` checks both halves and returns `True` only if both are valid. Because the level label and the context are inside `M'`, each half is domain-separated: it cannot be stripped and passed off as a standalone ML-DSA or EdDSA signature over `M`, and the context binds the classical half too.
- **SLH-DSA:** standard FIPS 205 pure mode with context, hedged (randomized) signing.

## Sizes

Raw sizes are from FIPS 203, 204 and 205. The totals add the 3-byte header and the classical part.

**Hybrid KEM**

| Level | Public key | Secret key | KEM ciphertext | Envelope overhead | Shared secret |
|-------|-----------:|-----------:|---------------:|------------------:|--------------:|
| MLKEM768_X25519 | 3+1184+32 = **1219** | 3+2400+32 = **2435** | 3+1088+32 = **1123** | 1123+12+16 = **1151** | 32 |
| MLKEM1024_X448 | 3+1568+56 = **1627** | 3+3168+56 = **3227** | 3+1568+56 = **1627** | 1627+12+16 = **1655** | 32 |

**ML-DSA (hybrid / pure)**

| Level | Public key | Secret key | Signature |
|-------|-----------:|-----------:|----------:|
| MLDSA65_ED25519 | 3+1952+32 = **1987** | 3+4032+32 = **4067** | 3+3309+64 = **3376** |
| MLDSA87_ED448 | 3+2592+57 = **2652** | 3+4896+57 = **4956** | 3+4627+114 = **4744** |
| MLDSA65 | **1955** | **4035** | **3312** |
| MLDSA87 | **2595** | **4899** | **4630** |

**SLH-DSA**

| Variant | Public key | Secret key | Signature |
|---------|-----------:|-----------:|----------:|
| SHA2_128s | 35 | 67 | 7859 |
| SHA2_128f | 35 | 67 | 17091 |
| SHA2_192s | 51 | 99 | 16227 |
| SHA2_256s | 67 | 131 | 29795 |
| SHAKE_128s | 35 | 67 | 7859 |
| SHAKE_256f | 67 | 131 | 49859 |

Reference timings from one local run of `Benchmark(20)` (Release build) on an Apple Silicon laptop (macOS arm64), measured
before the upgrade to .NET 10. They are indicative only: timings on the ODC runtime (linux-x64, shared capacity) will
differ and are usually slower, so run `Benchmark` from role-restricted logic to measure your own environment:
- ML-KEM-768 + X25519: encaps and decaps about 0.5 ms
- ML-DSA-65 + Ed25519: sign about 2 ms, verify about 0.6 ms
- RSA-2048: keygen about 130 ms, decrypt and sign about 2.8 ms
- SLH-DSA-SHA2-128s: sign about 520 ms
- SLH-DSA-SHA2-192s: sign about 900 ms
- Full benchmark: about 10 s

## Errors

| Situation | Behavior |
|-----------|----------|
| Unknown level/variant | `ArgumentException` listing the valid values (the text you passed is not echoed back) |
| Null / empty / truncated / wrong-length binary | `ArgumentNullException` / `ArgumentException` (names the parameter and the expected object; never echoes content or header byte values) |
| Secret key of the right length but corrupted content | `ArgumentException`: "SecretKey is malformed or corrupted." |
| Wrong object type or family (public key as secret, KEM key to Sign, ...) | `ArgumentException` |
| Key and ciphertext/signature/envelope of different levels | `ArgumentException` |
| Context longer than 255 UTF-8 bytes | `ArgumentException` |
| Envelope authentication failure | `CryptographicException` with the fixed "Decryption failed: authentication failed ..." message |
| Bad signature (valid format) | `IsValid = False` |
| Wrong KEM key / tampered ML-KEM ciphertext | Different `SharedSecret` (ML-KEM implicit rejection) |
| Low-order X25519/X448 ephemeral key in a KEM ciphertext | `Kem_Decapsulate`: `ArgumentException` (`ParamName = "Ciphertext"`); `Hybrid_Decrypt`: the fixed "Decryption failed" `CryptographicException` |
| `Benchmark` called within 60 s of the previous run on the same instance | `InvalidOperationException` ("Benchmark refused ...") |
| `Benchmark` internal self-check fails (a freshly made signature does not verify) | `InvalidOperationException` ("Benchmark self-check failed ...") |
| Input + output above ~5.5 MB in `Hybrid_Encrypt` | `ArgumentException` (payload limit) |

In ODC, these exceptions reach your logic flows as `AllExceptions`.

## Security notes

- **Protect secret keys.** Secret keys stay in server actions only. See [Key storage](#key-storage) for the concrete pattern (ODC Secret setting, or keys wrapped under a master key for many keys). Never log them, send them to the client, or put them in plain entity attributes.
- **The library keeps no secret state.** It does not log, cache or return in error messages any secret key, shared secret or plaintext. The only static state is one thread-safe BouncyCastle `SecureRandom` that reads every random byte directly from the OS CSPRNG (no in-process seeded generator), immutable algorithm tables, and the `Benchmark` throttle timestamp. Intermediate secrets (IKM, partial shared secrets, raw key bytes) are wiped with `CryptographicOperations.ZeroMemory` in `finally` blocks, so they are also wiped when an exception is thrown. This is best effort: BouncyCastle key objects and HKDF state keep their own copies until garbage collection.
- **Transport is out of scope.** This library protects application data: stored payloads, messages between systems, signatures. Making TLS itself post-quantum (hybrid key exchange on HTTPS endpoints) is the platform's job: ODC, the CDN and AWS.
- **Shared secrets:** use `SharedSecret` directly as a symmetric key, or put it through a KDF with your own label. Don't reuse it across unrelated purposes.
- **Detecting tampering with raw KEM:** `Kem_Decapsulate` does not detect a wrong key or a modified ML-KEM ciphertext (it returns a different secret); it only throws for a low-order ECDH ephemeral key. Confirm the key with an AEAD, or use `Hybrid_Encrypt`/`Hybrid_Decrypt`.
- **Nonces:** every envelope uses a fresh KEM encapsulation, so every envelope gets a new key and a random nonce, and nonce reuse under one key cannot happen.
- **Associated data:** use `AssociatedData` to bind context such as a record id, tenant, purpose and key id. A decrypt with a different value fails. It is not stored in the envelope; see [Associated data layout](#associated-data-layout).
- **Signature context:** the signature `Context` gives domain separation, for example `"invoice-v1"` versus `"login-challenge"`. A signature made under one context does not verify under another.
- **Timing:** constant-time behavior depends on BouncyCastle's managed implementations. AES-GCM uses BouncyCastle's AES engine (hardware intrinsics when available).
- **Algorithm agility:** the version and algorithm-id header lets later releases add algorithms or rotate formats without making existing data ambiguous. Algorithm ids are never renumbered. The header does **not** identify the key: see [Key rotation](#key-rotation).
- **No freshness:** envelopes and signatures carry no timestamp, nonce or counter; see [Replay](#replay).
- **Not covered:** no key revocation, PKI, certificate formats or interoperable X.509 composite encodings. The hybrid formats are specific to this library, except the pure ML-DSA and SLH-DSA signature bodies, which are standard FIPS encodings.

## Security guidance

### Sender authentication

`Hybrid_Encrypt` is anonymous and `Hybrid_Decrypt` only proves that the envelope was not modified. When the recipient
must know who sent the data, combine encryption with a signature:

1. **Register sender keys out of band.** Each sender runs `Sign_GenerateKeyPair` once. An administrator stores the
   sender's `PublicKey` in the recipient's own registry (for example an entity `SenderKey` with `SenderId`, `KeyId`,
   `PublicKey`, `Status`). This is the *pinned* key.
2. **Sender:**
   - `AD = "app:v1|sender=<SenderId>|recipientKeyId=<RecipientKeyId>|msgId=<MessageId>"`
   - `Envelope = Hybrid_Encrypt(RecipientPublicKey, Data, AD)`
   - `Signature = Sign(SenderSecretKey, Envelope, Context = "app:v1|purpose=msg|sender=<SenderId>|keyId=<SenderKeyId>")`
   - Send `SenderId`, `SenderKeyId`, `MessageId`, `Envelope` and `Signature`.
3. **Recipient:**
   - Look up the sender's public key **in its own registry** by `(SenderId, SenderKeyId)`. Never use a public key that
     arrives in the same request.
   - `Verify(PinnedPublicKey, Envelope, Signature, same Context)`. Stop if `IsValid = False`.
   - Rebuild `AD` from the claimed `SenderId` and `Hybrid_Decrypt(RecipientSecretKey, Envelope, AD)`.

Binding the sender id into both the signature `Context` and the envelope `AssociatedData` stops an attacker from
stripping the signature and re-signing the envelope under their own key: the re-signed message names a different
sender, so the rebuilt `AD` no longer matches and decryption fails. Use the same pattern (pinned key, sender id and
key id in `Context`) for plain signed documents.

### Key storage

**Secret keys exist only in server actions.** Never put a `SecretKey` in a client variable, screen, local storage,
log message, audit record, or REST/Service Action response, and never pass it to client-side logic.

**Few keys (one per app or environment): ODC Secret setting.** Store `BinaryDataToBase64(SecretKey)` in an ODC
**Secret** setting and convert it back with `Base64ToBinaryData` inside the server action that uses it. Keep the
`PublicKey` in a normal setting or entity. Base64 lengths:

| Level / variant | PublicKey bytes / Base64 chars | SecretKey bytes / Base64 chars |
|---|---:|---:|
| MLKEM768_X25519 | 1219 / 1628 | 2435 / **3248** |
| MLKEM1024_X448 | 1627 / 2172 | 3227 / **4304** |
| MLDSA65_ED25519 | 1987 / 2652 | 4067 / **5424** |
| MLDSA87_ED448 | 2652 / 3536 | 4956 / **6608** |
| MLDSA65 | 1955 / 2608 | 4035 / **5380** |
| MLDSA87 | 2595 / 3460 | 4899 / **6532** |
| SLH-DSA SHA2_128s / SHA2_128f / SHAKE_128s | 35 / 48 | 67 / **92** |
| SLH-DSA SHA2_192s | 51 / 68 | 99 / **132** |
| SLH-DSA SHA2_256s / SHAKE_256f | 67 / 92 | 131 / **176** |

The administrator who sets the value must confirm that the setting holds the **full** value (the character count
matches the table; no line breaks or trailing spaces were lost when pasting). This library has not verified the
maximum length of ODC Secret settings. A truncated key is always rejected and never silently used:
`Base64ToBinaryData` fails on broken Base64; otherwise the library throws `ArgumentException` ("has an invalid length
... expected N bytes"); a key of the right length with damaged content fails with "SecretKey is malformed or corrupted."

**Many keys (per tenant or per user): wrap them before storing.** Never store a raw `SecretKey` in a plain entity
attribute. Wrap each key under a master key pair instead:

1. Create one master KEM key pair (`Kem_GenerateKeyPair`). Put the master `SecretKey` in an ODC Secret setting (as
   above) and the master `PublicKey` in a normal setting.
2. For each tenant or user key: `Wrapped = Hybrid_Encrypt(MasterPublicKey, TenantSecretKey, AD = "pqc-keywrap:v1|tenant=<TenantId>|keyId=<KeyId>|masterKeyId=<MasterKeyId>")`.
   Store `Wrapped`, `KeyId`, `MasterKeyId`, `Level`, the tenant `PublicKey` and a `Status` in the entity.
3. In the server action that needs the key, unwrap it with `Hybrid_Decrypt(MasterSecretKey, Wrapped, same AD)`, use
   it, and do not return it or keep it in a session or site variable.

Binding the tenant and key id into the wrap `AD` stops one tenant's wrapped key from being swapped into another
tenant's record.

### Key rotation

The binary format identifies the **algorithm**, not the **key**, so rotation needs a key id that you manage:

- Give every key pair a `KeyId` (for example `kem-2026-01`). Store the `KeyId` next to every envelope or signature
  it produced, and bind it into `AssociatedData` / `Context` (`...|keyId=kem-2026-01`) so a value cannot be
  re-labelled with another key id.
- **Rotate:** generate the new pair, make it the only key used for new encryptions and signatures, and publish the new
  public key. Keep the old secret key **decrypt-only** (encryption keys) or **retired** (signing keys: still trusted to
  verify existing signatures, never used to sign) until all data under it has been re-encrypted with the new key by a
  background job. Then destroy the old secret key.
- **Suggested cryptoperiods** (starting points; align them with your policy and NIST SP 800-57 Part 1): KEM /
  encryption keys about 1 year for new encryptions; ML-DSA signing keys 1–2 years; SLH-DSA keys for long-lived roots
  or archives up to about 3 years of signing use. Verification keys stay valid for as long as signed data must verify.
- **Compromise response:** stop using the key immediately (switch new operations to a fresh `KeyId`); mark the key
  compromised in your registry so `Verify` callers reject it; re-encrypt data still protected by it and assume that
  data was exposed; re-sign artifacts that must stay trusted (signatures carry no timestamp, so you cannot tell which
  signatures were made before the compromise); rotate the master wrapping key if it may also be affected; review logs.

### Associated data layout

`AssociatedData` is authenticated but **not stored in the envelope**: decryption needs exactly the same bytes, so
build them the same way on both sides, ideally with one shared server action. A canonical, versioned layout (UTF-8):

```
app:v1|tenant=<TenantId>|entity=<EntityName>|id=<RecordId>|keyId=<KeyId>
e.g. app:v1|tenant=t-001|entity=Document|id=42|keyId=kem-2026-01
```

Rules: fixed field order; no optional fields (use an empty value instead); no spaces or line breaks; restrict values
to `[A-Za-z0-9._-]` (or escape `|` and `=`); change the `v1` prefix when you change the layout, and keep building the
old layout for data written with it. A single differing byte (case, trailing space, number formatting) makes
`Hybrid_Decrypt` fail with "Decryption failed". The same rules apply to the signature `Context` (max 255 UTF-8 bytes).

### Replay

Envelopes and signatures carry **no freshness** (no timestamp, nonce or counter). An attacker who captures a valid
envelope or signature can submit it again, and it will still decrypt or verify. When that matters:

- **Signed challenges / logins:** the server issues a random single-use nonce with a short expiry (for example 32
  random bytes, valid 2 minutes, stored server-side); the client signs `nonce || timestamp || action`; the server
  checks the signature against the pinned key, that the nonce exists and is unused, and that the timestamp is
  within the allowed window, then deletes the nonce.
- **Messages:** include a unique message id and timestamp in the signed data and in `AssociatedData`, and reject
  message ids you have already processed.

### CPU cost and rate limiting

ODC external logic runs on shared, time-limited capacity. Signing is the expensive operation: SLH-DSA "s" variants
take about 0.4–1 s per signature (more on ODC), ML-DSA a few milliseconds, and `Benchmark` up to 25 s.

- Authenticate and rate-limit (per user / client) any screen action, REST endpoint or Service Action that triggers
  signing, especially SLH-DSA. Do not expose signing to anonymous users.
- Do not sign in loops inside one request; move bulk signing to timers or workflows.
- `Benchmark` is admin-only; see [Benchmark](#benchmark).

## Compliance

- **Algorithms:** implements the NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) algorithms, with the
  standard parameter sets and encodings, plus AES-256-GCM (SP 800-38D) and HKDF-SHA256 (RFC 5869 / SP 800-56C).
- **Hybrid KEM combiner:** follows the NIST SP 800-227 / SP 800-56C Rev 2 pattern for combining shared secrets: the
  approved ML-KEM shared secret comes first, and the classical ECDH secret is appended as auxiliary key material
  (Z' = Z || T), fed to an approved KDF (HKDF-SHA256) together with the ciphertext and public key transcript.
- **Not a validated module:** this library is **not** a FIPS 140-3 validated cryptographic module. It uses the
  standard (non-FIPS) BouncyCastle.Cryptography distribution, and no CMVP certificate covers this code. Do not
  claim FIPS 140-3 validation for systems that use it.
- **Classical components:** X25519, X448, Ed25519 and Ed448 are used as the classical half of the hybrids. They are
  not FIPS-approved key-establishment schemes in this configuration; their role is defence in depth if a weakness
  is found in the post-quantum algorithms.
- **Hybrid design model:** the hybrid KEM and hybrid signature constructions follow the approach of RFC 9980
  (Post-Quantum Cryptography in OpenPGP) and hybrid TLS key exchange; the encodings are specific to this library.

## Usage notes

- **Encrypt for a recipient:**
  1. `Kem_GenerateKeyPair` once.
  2. Publish the `PublicKey` and store the `SecretKey` securely.
  3. Senders call `Hybrid_Encrypt(PublicKey, data, ad)`.
  4. The recipient calls `Hybrid_Decrypt(SecretKey, envelope, ad)`.
- **Store keys as text:** `BinaryDataToBase64(PublicKey)` gives a short text for Settings. The default level's public key is about 1.6 KB in Base64.
- **Payload limit:** ODC limits external logic calls to about 5.5 MB of input plus output combined. With `Hybrid_Encrypt` the plaintext travels in and the envelope travels out, so keep plaintexts under roughly 2.7 MB (the library accepts at most 2,748,815 bytes with the default level and no associated data). The check counts raw bytes; if the platform counts an encoded (for example Base64) form, the real limit is lower, so stay well below it. For larger files, encrypt them in chunks or encrypt a reference to external storage.
- **Execution time:** SLH-DSA "s" signing takes about 0.4–1 s per call on a laptop and is slower on ODC. Avoid signing in loops inside a single request.
- **Benchmark:** an administrator runs `Benchmark` with 5–20 iterations, from role-restricted logic, to measure the real ODC runtime. Overrun past the 25 s budget is bounded by the operation in flight (at most a warm-up plus one iteration of the current row), and a second run on the same instance must wait 60 s.

## Installation

1. Get `PostQuantumCrypto_Asset.zip`: download it from a GitHub release (verify it first; see
   [Supply chain and release integrity](#supply-chain-and-release-integrity)) or build it yourself
   (see [Build, test, package](#build-test-package)).
2. In the ODC Portal, open **External Libraries** and choose **Upload new library** (or **Upload new revision** to
   update an existing one). Upload `PostQuantumCrypto_Asset.zip` and publish the library.
3. In ODC Studio, open your app, choose **Add dependency**, select the **PostQuantumCrypto** library and the actions you need.
4. Call the actions from **server actions only** when they handle secret keys (see [Key storage](#key-storage)).

## Telemetry

None. The library does not log, emit metrics or traces, or call any external service. Nothing about inputs, outputs
or keys leaves the call except the action outputs and, on failure, an exception message that never contains secret
keys, shared secrets, plaintexts or header byte values. Add any auditing you need (for example "document signed by
user X with KeyId Y") in your own ODC logic, and never log secret keys, shared secrets or plaintexts there either.

## Constraints

- **Stateless:** each call is independent. No keys, sessions or results are kept between calls; store keys yourself
  (see [Key storage](#key-storage)). The only in-memory state is the per-instance `Benchmark` throttle timestamp.
- **Execution time:** ODC external logic calls time out after about **95 s**. Ordinary operations take milliseconds;
  SLH-DSA "s" signing takes about 0.4–1 s on a laptop and longer on ODC. Do not sign in loops inside one request.
- **Memory:** ODC external logic runs with about **1 GB** of memory. The payload limit below keeps this library's
  buffers well inside it.
- **Payload:** about **5.5 MB** of input plus output per call. `Hybrid_Encrypt` rejects calls where raw input plus
  output would exceed 5,500,000 bytes (largest plaintext: 2,748,815 bytes with `MLKEM768_X25519` and no associated
  data). The check counts **raw bytes**; if the platform counts an encoded form such as Base64 (about 4/3 larger),
  the real limit is lower, so stay well below it and chunk large files or encrypt a reference to external storage.
- **Benchmark:** admin-only diagnostic. 25 s time budget per run; each runtime instance refuses a new run within
  60 s of the previous one. Call it only from role-restricted server logic (see [Benchmark](#benchmark)).
- **Secret keys:** server actions only; never on the client, in logs or in API responses.
- **Not a FIPS 140-3 validated module** (see [Compliance](#compliance)).

## Build, test, package

From the repository root (macOS / Linux):

```bash
dotnet build OutSystems.PostQuantumCrypto/OutSystems.PostQuantumCrypto.slnx
dotnet test  OutSystems.PostQuantumCrypto/OutSystems.PostQuantumCrypto.slnx

# Package: test first, publish into a clean folder, zip the folder contents into ./PostQuantumCrypto_Asset.zip
dotnet test OutSystems.PostQuantumCrypto.UnitTests/OutSystems.PostQuantumCrypto.UnitTests.csproj -c Release
rm -rf publish PostQuantumCrypto_Asset.zip
dotnet publish OutSystems.PostQuantumCrypto/OutSystems.PostQuantumCrypto.csproj -c Release -r linux-x64 --self-contained false \
  -p:ContinuousIntegrationBuild=true -o publish
(cd publish && zip -X -r ../PostQuantumCrypto_Asset.zip .)
shasum -a 256 PostQuantumCrypto_Asset.zip
```

On Windows, run `powershell -ExecutionPolicy Bypass -File .\OutSystems.PostQuantumCrypto\generate_upload_package.ps1`. It does the
same steps and writes the same `PostQuantumCrypto_Asset.zip` at the repository root. The execution-policy bypass applies to that
PowerShell process only.

The package contains `OutSystems.PostQuantumCrypto.dll` (debug info embedded, no separate `.pdb`), `OutSystems.PostQuantumCrypto.xml`,
`OutSystems.PostQuantumCrypto.deps.json`, `BouncyCastle.Cryptography.dll`, `OutSystems.ExternalLibraries.SDK.dll`,
`resources/PostQuantumCrypto_icon.png`, `LICENSE` and `THIRD-PARTY-NOTICES.txt`.

To upload `PostQuantumCrypto_Asset.zip` and use the library in an app, see [Installation](#installation).

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`; see below.

## Supply chain and release integrity

- **Pinned actions:** every GitHub Action in `.github/workflows` is pinned to a full commit SHA, with the version in a
  trailing comment. Dependabot (`.github/dependabot.yml`) proposes weekly updates for actions and NuGet packages.
- **Locked dependencies:** both projects use NuGet lock files (`packages.lock.json`, committed). CI restores with
  `--locked-mode`, so any change in the resolved packages fails the build until the lock file is updated on purpose
  (`dotnet restore --force-evaluate`).
- **Release pipeline:** a read-only `build` job restores (locked), runs the tests with an **85 % line-coverage gate**,
  publishes, and creates `PostQuantumCrypto_vX.Y.Z.zip` and `SHA256SUMS`. A separate final `release` job, the only one with
  `contents: write`, `id-token: write` and `attestations: write`, verifies the checksums, creates a
  [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)
  and publishes both files to the GitHub release. The tag name reaches scripts only through an environment
  variable, quoted.
- **Deterministic builds:** in GitHub Actions `ContinuousIntegrationBuild` is on (deterministic, build paths mapped
  to `/_/`), and debug info is embedded in the DLL, so stack traces and the package do not expose build machine paths.
- **Verify a release** before uploading it to ODC:

  ```bash
  sha256sum -c SHA256SUMS
  gh attestation verify PostQuantumCrypto_vX.Y.Z.zip --repo <owner>/OutSystems.Extension.PostQuantumCrypto
  ```

## Technical details

- **Dependencies:** see [Libraries used](#libraries-used)
- **Crypto library:** BouncyCastle.Cryptography v2.7.0 (managed; ML-KEM, ML-DSA, SLH-DSA, X25519/X448, Ed25519/Ed448, HKDF, AES-GCM, RSA)
- **Target:** .NET 10.0 (`net10.0`), linux-x64 (framework-dependent); SDK pinned to 10.0.404 by `global.json` (`rollForward: latestPatch`)
- **ODC SDK:** OutSystems.ExternalLibraries.SDK v1.7.0
- **Tests:** xUnit 2.9.3, including known-answer and frozen wire-format vectors
- **Compliance:** implements FIPS 203/204/205 algorithms; not a FIPS 140-3 validated module (see [Compliance](#compliance))
- **License:** BSD-3-Clause. Third-party licences (BouncyCastle MIT, OutSystems.ExternalLibraries.SDK BSD-3-Clause) are in `THIRD-PARTY-NOTICES.txt`, which ships in the package.
