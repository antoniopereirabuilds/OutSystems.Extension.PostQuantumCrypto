## What it does

PostQuantumCrypto adds post-quantum encryption and digital signatures to ODC apps, using NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA). By default each is paired with a classical algorithm, so data stays safe unless both are broken. Keys, envelopes and signatures are self-describing Binary Data.

## Actions

| Action | What it does | Key inputs | Key outputs |
|--------|-------------|-----------|-------------|
| Kem_GenerateKeyPair | Creates an encryption key pair | Level: Text | PublicKey, SecretKey: Binary Data |
| Kem_Encapsulate | Creates a 32-byte shared secret for a key | PublicKey: Binary Data | Ciphertext, SharedSecret: Binary Data |
| Kem_Decapsulate | Recovers the shared secret | SecretKey, Ciphertext: Binary Data | SharedSecret: Binary Data |
| Hybrid_Encrypt | Encrypts data into one envelope | RecipientPublicKey, Plaintext, AssociatedData | Envelope: Binary Data |
| Hybrid_Decrypt | Decrypts and checks an envelope | SecretKey, Envelope, AssociatedData | Plaintext: Binary Data |
| Sign_GenerateKeyPair | Creates an ML-DSA signing key pair | Level: Text | PublicKey, SecretKey: Binary Data |
| Sign | Signs a message with ML-DSA | SecretKey, Message, Context | Signature: Binary Data |
| Verify | Checks an ML-DSA signature | PublicKey, Message, Signature, Context | IsValid: Boolean |
| SlhDsa_GenerateKeyPair | Creates an SLH-DSA key pair | Variant: Text | PublicKey, SecretKey: Binary Data |
| SlhDsa_Sign | Signs a message with SLH-DSA | SecretKey, Message, Context | Signature: Binary Data |
| SlhDsa_Verify | Checks an SLH-DSA signature | PublicKey, Message, Signature, Context | IsValid: Boolean |
| Benchmark | Admin-only speed test of all algorithms | Iterations: Integer | Results: BenchmarkResult List |

An empty Level selects MLKEM768_X25519 (encryption) or MLDSA65_ED25519 (signing); an empty Variant selects SHA2_128s.

## Structures

| Structure | What it represents | Key fields |
|-----------|--------------------|-----------|
| BenchmarkResult | Timing for one operation of one algorithm | Operation, Algorithm, AverageMs, MinMs, MaxMs |

Other fields: OutputSizeBytes, Iterations and Skipped.

## How to use

- Run Kem_GenerateKeyPair once. Store the SecretKey as Base64 (BinaryDataToBase64) in an ODC Secret setting and the PublicKey in a normal setting.
- To encrypt text, convert it with TextToBinaryData, call Hybrid_Encrypt with the PublicKey, and store the returned Envelope in a Binary Data attribute.
- To decrypt, convert the SecretKey setting with Base64ToBinaryData, call Hybrid_Decrypt with the stored Envelope, and convert the Plaintext with BinaryDataToText.
- Files from an Upload widget are already Binary Data: pass them straight to Hybrid_Encrypt as Plaintext.
- If you use AssociatedData (for example a record id), rebuild exactly the same value for Hybrid_Decrypt.
- To sign, run Sign_GenerateKeyPair once and call Sign. Call Verify only with a public key you stored beforehand, never one sent with the signature.

## Libraries used

All cryptography comes from BouncyCastle.Cryptography 2.7.0 (MIT). It also ships OutSystems.ExternalLibraries.SDK 1.7.0 (BSD-3-Clause) and targets .NET 10.

## Constraints

- Use secret keys only in server actions; never in screens, client variables, logs or API responses.
- Encryption is anonymous: a successful decrypt proves integrity, not who sent it. Add a signature when the sender matters.
- Each call allows about 5.5 MB of input plus output, so plaintexts up to about 2.7 MB. This counts raw bytes; if the platform counts Base64, the real limit is lower.
- About 95 s and 1 GB per call. SLH-DSA signing can exceed a second.
- Benchmark is admin-only: it stops after 25 s and refuses a new run within 60 s on the same instance.
- Stateless and does not log.
- Implements FIPS 203/204/205 algorithms but is not a FIPS 140-3 validated module.
