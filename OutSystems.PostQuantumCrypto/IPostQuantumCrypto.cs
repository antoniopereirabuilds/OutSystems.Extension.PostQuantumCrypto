using System.Collections.Generic;
using OutSystems.ExternalLibraries.SDK;

namespace OutSystems.PostQuantumCrypto
{
    /// <summary>
    /// Post-quantum hybrid key exchange, encryption and signatures (NIST FIPS 203/204/205)
    /// for OutSystems Developer Cloud. All cryptography is implemented with BouncyCastle (pure managed C#).
    /// </summary>
    /// <remarks>
    /// All keys, ciphertexts, envelopes and signatures are self-describing Binary Data:
    /// a 3-byte header (format version, algorithm id, object type) followed by the raw algorithm encodings.
    /// Implements the FIPS 203/204/205 algorithms, but is NOT a FIPS 140-3 validated module (non-FIPS BouncyCastle);
    /// the classical X25519/X448/Ed25519/Ed448 components are not FIPS-approved. Secret keys must stay in server
    /// actions only. See the README "Security guidance" section.
    /// <para>
    /// Runs as ODC external logic (linux-x64, stateless). Each call is independent: no keys or results are kept
    /// between calls, and the library does not log. ODC limits each call to about 95 s, 1 GB of memory and about
    /// 5.5 MB of input plus output. All actions are exposed in ODC Studio as server actions of the <c>PostQuantumCrypto</c> library.
    /// </para>
    /// <para>
    /// Exceptions surface in ODC logic flows as <c>AllExceptions</c>. Error messages never contain secret keys,
    /// shared secrets, plaintexts or header byte values.
    /// </para>
    /// </remarks>
    [OSInterface(
        Name = "PostQuantumCrypto",
        Description = "Post-quantum hybrid key exchange, encryption and signatures (NIST FIPS 203/204/205).",
        IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
    )]
    public interface IPostQuantumCrypto
    {
        #region Hybrid KEM (ML-KEM + ECDH)

        /// <summary>
        /// Generates a hybrid KEM key pair (ML-KEM combined with classical ECDH).
        /// </summary>
        /// <param name="Level">Security level: "MLKEM768_X25519" (default when empty) or "MLKEM1024_X448".</param>
        /// <param name="PublicKey">Self-describing hybrid public key. Safe to share.</param>
        /// <param name="SecretKey">Self-describing hybrid secret key. Keep secret.</param>
        /// <exception cref="System.ArgumentException"><paramref name="Level"/> is not a supported KEM level (the message lists the valid values).</exception>
        /// <remarks>
        /// Level names are case-insensitive; an empty or whitespace <paramref name="Level"/> selects MLKEM768_X25519.
        /// Sizes: MLKEM768_X25519 public key 1219 bytes, secret key 2435 bytes; MLKEM1024_X448 public key 1627 bytes,
        /// secret key 3227 bytes.
        /// </remarks>
        [OSAction(
            Description = "Generates a hybrid KEM key pair (ML-KEM + ECDH). Level: MLKEM768_X25519 (default) or MLKEM1024_X448.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Kem_GenerateKeyPair(
            [OSParameterAttribute(Description = "Security level: \"MLKEM768_X25519\" (default when empty) or \"MLKEM1024_X448\".")]
            string Level,

            [OSParameterAttribute(Description = "Self-describing hybrid public key (header + ML-KEM encapsulation key + ECDH public key). Safe to share.")]
            out byte[] PublicKey,

            [OSParameterAttribute(Description = "Self-describing hybrid secret key. Server actions only: keep it in an ODC Secret setting (Base64) or wrapped (encrypted) in an entity; never in client variables, screens, logs or REST responses.")]
            out byte[] SecretKey
        );

        /// <summary>
        /// Encapsulates a fresh 32-byte shared secret to the holder of the given hybrid public key.
        /// </summary>
        /// <param name="PublicKey">Recipient's hybrid KEM public key (from Kem_GenerateKeyPair).</param>
        /// <param name="Ciphertext">KEM ciphertext to send to the recipient.</param>
        /// <param name="SharedSecret">32-byte shared secret (HKDF-SHA256 combination of the ML-KEM and ECDH secrets).</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="PublicKey"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// <paramref name="PublicKey"/> is empty, has a wrong header, length, object type or family (for example a secret
        /// key or a signing key), or contains an invalid ML-KEM or ECDH public key.
        /// </exception>
        [OSAction(
            Description = "Encapsulates a fresh 32-byte shared secret to a hybrid KEM public key. Send the Ciphertext to the key owner; keep the SharedSecret private.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Kem_Encapsulate(
            [OSParameterAttribute(Description = "Recipient's hybrid KEM public key (from Kem_GenerateKeyPair). The level is inferred from its header.")]
            byte[] PublicKey,

            [OSParameterAttribute(Description = "Self-describing KEM ciphertext (header + ML-KEM ciphertext + ECDH ephemeral public key). Send it to the recipient.")]
            out byte[] Ciphertext,

            [OSParameterAttribute(Description = "32-byte shared secret. Use it as a symmetric key; never log or persist it in clear.")]
            out byte[] SharedSecret
        );

        /// <summary>
        /// Recovers the 32-byte shared secret from a KEM ciphertext using the hybrid secret key.
        /// </summary>
        /// <param name="SecretKey">Hybrid KEM secret key (from Kem_GenerateKeyPair).</param>
        /// <param name="Ciphertext">KEM ciphertext produced by Kem_Encapsulate.</param>
        /// <param name="SharedSecret">32-byte shared secret.</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Ciphertext"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// Malformed input: wrong header, length, object type or family; key and ciphertext of different levels; a
        /// corrupted secret key ("SecretKey is malformed or corrupted."); or a low-order ECDH ephemeral public key in the
        /// ciphertext (ParamName "Ciphertext").
        /// </exception>
        /// <remarks>
        /// A wrong secret key or a modified ML-KEM ciphertext does NOT throw: ML-KEM implicit rejection returns a
        /// different, random-looking secret. Confirm the secret with an AEAD, or use Hybrid_Encrypt / Hybrid_Decrypt.
        /// </remarks>
        [OSAction(
            Description = "Recovers the 32-byte shared secret from a hybrid KEM ciphertext. A wrong key or modified ML-KEM ciphertext yields a different (random-looking) secret (ML-KEM implicit rejection), so confirm the secret with an AEAD. Throws ArgumentException if the ECDH ephemeral key in the ciphertext is a rejected low-order point.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Kem_Decapsulate(
            [OSParameterAttribute(Description = "Hybrid KEM secret key (from Kem_GenerateKeyPair). Server actions only.")]
            byte[] SecretKey,

            [OSParameterAttribute(Description = "KEM ciphertext produced by Kem_Encapsulate for the matching public key.")]
            byte[] Ciphertext,

            [OSParameterAttribute(Description = "32-byte shared secret. Never log or persist it in clear.")]
            out byte[] SharedSecret
        );

        #endregion

        #region Hybrid envelope encryption (KEM + AES-256-GCM)

        /// <summary>
        /// Encrypts data for a recipient: hybrid KEM + AES-256-GCM, packaged as one self-describing envelope.
        /// Encryption is anonymous: anyone holding the public key can create a valid envelope, so it proves nothing
        /// about the sender. For sender authentication, also Sign the data and Verify against a pinned public key.
        /// </summary>
        /// <param name="RecipientPublicKey">Recipient's hybrid KEM public key.</param>
        /// <param name="Plaintext">Data to encrypt.</param>
        /// <param name="AssociatedData">Optional data authenticated but not encrypted; must be supplied identically to decrypt.</param>
        /// <param name="Envelope">header | KEM ciphertext | 12-byte nonce | AES-GCM ciphertext + 16-byte tag.</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="RecipientPublicKey"/> or <paramref name="Plaintext"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// <paramref name="RecipientPublicKey"/> is not a valid KEM public key, or input plus output would exceed the
        /// 5.5 MB (5,500,000 byte) payload limit (ParamName "Plaintext").
        /// </exception>
        /// <remarks>
        /// A null <paramref name="AssociatedData"/> is treated as empty. The envelope is the plaintext length plus a fixed
        /// overhead of 1151 bytes (MLKEM768_X25519) or 1655 bytes (MLKEM1024_X448). With the default level and no
        /// associated data the largest accepted plaintext is 2,748,815 bytes. The limit counts raw bytes; if the
        /// platform counts an encoded (for example Base64) form, the practical limit is lower.
        /// </remarks>
        [OSAction(
            Description = "Encrypts data for a recipient using hybrid KEM (ML-KEM + ECDH) and AES-256-GCM. Returns a single self-describing envelope. Anonymous: it does not authenticate the sender (anyone with the public key can encrypt); use Sign for that.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Hybrid_Encrypt(
            [OSParameterAttribute(Description = "Recipient's hybrid KEM public key (from Kem_GenerateKeyPair).")]
            byte[] RecipientPublicKey,

            [OSParameterAttribute(Description = "Data to encrypt (may be empty). Keep input + output under the ODC 5.5 MB payload limit.")]
            byte[] Plaintext,

            [OSParameterAttribute(Description = "Optional associated data: authenticated but not encrypted and NOT stored in the envelope. Rebuild the exact same bytes for Hybrid_Decrypt (e.g. \"app:v1|tenant=...|entity=...|id=...|keyId=...\").")]
            byte[] AssociatedData,

            [OSParameterAttribute(Description = "Encrypted envelope: header | KEM ciphertext | 12-byte nonce | ciphertext + 16-byte GCM tag.")]
            out byte[] Envelope
        );

        /// <summary>
        /// Decrypts an envelope produced by Hybrid_Encrypt. A successful decrypt proves integrity, not origin:
        /// anyone with the public key could have produced the envelope.
        /// </summary>
        /// <param name="SecretKey">Recipient's hybrid KEM secret key.</param>
        /// <param name="Envelope">Envelope from Hybrid_Encrypt.</param>
        /// <param name="AssociatedData">Associated data used at encryption time (empty if none).</param>
        /// <param name="Plaintext">Decrypted data.</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Envelope"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// <paramref name="SecretKey"/> or <paramref name="Envelope"/> is malformed (wrong header, length, object type or
        /// family, or a truncated envelope), the two use different levels, or the secret key is corrupted.
        /// </exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">
        /// Authentication failed: wrong key, modified envelope (including a low-order ECDH ephemeral key) or different
        /// associated data. The message is always the same fixed "Decryption failed: ..." text and does not say which
        /// check failed.
        /// </exception>
        /// <remarks>A null <paramref name="AssociatedData"/> is treated as empty.</remarks>
        [OSAction(
            Description = "Decrypts an envelope from Hybrid_Encrypt. Throws \"Decryption failed\" if the key is wrong, the envelope was tampered with or the associated data differs. Success does NOT prove who sent it: verify a signature against a pinned key for that. Server actions only.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Hybrid_Decrypt(
            [OSParameterAttribute(Description = "Recipient's hybrid KEM secret key (from Kem_GenerateKeyPair). Server actions only.")]
            byte[] SecretKey,

            [OSParameterAttribute(Description = "Envelope produced by Hybrid_Encrypt.")]
            byte[] Envelope,

            [OSParameterAttribute(Description = "Associated data used in Hybrid_Encrypt (empty if none), rebuilt byte for byte; it is not stored in the envelope.")]
            byte[] AssociatedData,

            [OSParameterAttribute(Description = "The decrypted data.")]
            out byte[] Plaintext
        );

        #endregion

        #region ML-DSA signatures (hybrid by default)

        /// <summary>
        /// Generates a signing key pair (hybrid ML-DSA + EdDSA by default, or pure ML-DSA).
        /// </summary>
        /// <param name="Level">"MLDSA65_ED25519" (default when empty), "MLDSA87_ED448", "MLDSA65" or "MLDSA87".</param>
        /// <param name="PublicKey">Self-describing verification key.</param>
        /// <param name="SecretKey">Self-describing signing key.</param>
        /// <exception cref="System.ArgumentException"><paramref name="Level"/> is not a supported signature level (the message lists the valid values).</exception>
        /// <remarks>Level names are case-insensitive; an empty or whitespace <paramref name="Level"/> selects MLDSA65_ED25519.</remarks>
        [OSAction(
            Description = "Generates a signing key pair. Level: MLDSA65_ED25519 (default), MLDSA87_ED448, MLDSA65 or MLDSA87.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Sign_GenerateKeyPair(
            [OSParameterAttribute(Description = "Signature level: \"MLDSA65_ED25519\" (default when empty), \"MLDSA87_ED448\", \"MLDSA65\" or \"MLDSA87\".")]
            string Level,

            [OSParameterAttribute(Description = "Self-describing verification (public) key. Safe to share.")]
            out byte[] PublicKey,

            [OSParameterAttribute(Description = "Self-describing signing (secret) key. Server actions only: keep it in an ODC Secret setting (Base64) or wrapped (encrypted) in an entity; never in client variables, screens, logs or REST responses.")]
            out byte[] SecretKey
        );

        /// <summary>
        /// Signs a message with an ML-DSA (optionally hybrid) secret key.
        /// </summary>
        /// <param name="SecretKey">Signing key from Sign_GenerateKeyPair.</param>
        /// <param name="Message">Message bytes to sign.</param>
        /// <param name="Context">Optional FIPS 204 context string (max 255 UTF-8 bytes).</param>
        /// <param name="Signature">Self-describing signature.</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Message"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// <paramref name="SecretKey"/> is not a valid ML-DSA signing key (wrong header, length, object type or family, or
        /// corrupted content), or <paramref name="Context"/> is longer than 255 UTF-8 bytes.
        /// </exception>
        /// <remarks>Signing is hedged (randomized): signing the same message twice gives different signatures.</remarks>
        [OSAction(
            Description = "Signs a message with a key from Sign_GenerateKeyPair. Hybrid levels produce ML-DSA and EdDSA signatures concatenated. Signing costs CPU: authenticate and rate-limit any endpoint that triggers it. Signatures carry no freshness: include a nonce/timestamp in signed challenges.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Sign(
            [OSParameterAttribute(Description = "Signing (secret) key from Sign_GenerateKeyPair. The level is inferred from its header. Server actions only.")]
            byte[] SecretKey,

            [OSParameterAttribute(Description = "Message bytes to sign (may be empty).")]
            byte[] Message,

            [OSParameterAttribute(Description = "Optional FIPS 204 context string for domain separation (max 255 UTF-8 bytes). The same value is required to verify.")]
            string Context,

            [OSParameterAttribute(Description = "Self-describing signature.")]
            out byte[] Signature
        );

        /// <summary>
        /// Verifies a signature produced by Sign. Only meaningful against a pinned or pre-registered public key:
        /// never verify against a public key taken from the same request as the signature.
        /// </summary>
        /// <param name="PublicKey">Verification key from Sign_GenerateKeyPair.</param>
        /// <param name="Message">Message bytes that were signed.</param>
        /// <param name="Signature">Signature from Sign.</param>
        /// <param name="Context">Context string used when signing (empty if none).</param>
        /// <param name="IsValid">True only if the signature is valid (for hybrid levels: BOTH halves valid).</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="PublicKey"/>, <paramref name="Signature"/> or <paramref name="Message"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// Malformed input: <paramref name="PublicKey"/> or <paramref name="Signature"/> has a wrong header, length, object
        /// type or family, or contains an invalid key; key and signature use different levels; or
        /// <paramref name="Context"/> is longer than 255 UTF-8 bytes. An invalid signature does not throw.
        /// </exception>
        [OSAction(
            Description = "Verifies a signature from Sign. Returns False for an invalid signature (hybrid: both halves must verify); throws only on malformed input. Verify only against a pinned/pre-registered public key, never one supplied in the same request.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Verify(
            [OSParameterAttribute(Description = "Verification (public) key from Sign_GenerateKeyPair. Use a pinned/pre-registered key looked up by sender id, not one from the request.")]
            byte[] PublicKey,

            [OSParameterAttribute(Description = "Message bytes that were signed.")]
            byte[] Message,

            [OSParameterAttribute(Description = "Signature produced by Sign.")]
            byte[] Signature,

            [OSParameterAttribute(Description = "Context string used when signing (empty if none).")]
            string Context,

            [OSParameterAttribute(Description = "True only if the signature is valid for this key, message and context.")]
            out bool IsValid
        );

        #endregion

        #region SLH-DSA signatures (hash-based)

        /// <summary>
        /// Generates an SLH-DSA (FIPS 205, stateless hash-based) key pair.
        /// </summary>
        /// <param name="Variant">"SHA2_128s" (default when empty), "SHA2_128f", "SHA2_192s", "SHA2_256s", "SHAKE_128s" or "SHAKE_256f".</param>
        /// <param name="PublicKey">Self-describing SLH-DSA public key.</param>
        /// <param name="SecretKey">Self-describing SLH-DSA secret key.</param>
        /// <exception cref="System.ArgumentException"><paramref name="Variant"/> is not a supported SLH-DSA parameter set (the message lists the valid values).</exception>
        /// <remarks>Variant names are case-insensitive; an empty or whitespace <paramref name="Variant"/> selects SHA2_128s.</remarks>
        [OSAction(
            Description = "Generates an SLH-DSA (FIPS 205, hash-based) key pair for long-lived signatures. Variant: SHA2_128s (default), SHA2_128f, SHA2_192s, SHA2_256s, SHAKE_128s, SHAKE_256f.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void SlhDsa_GenerateKeyPair(
            [OSParameterAttribute(Description = "Parameter set: \"SHA2_128s\" (default when empty), \"SHA2_128f\", \"SHA2_192s\", \"SHA2_256s\", \"SHAKE_128s\" or \"SHAKE_256f\". 's' = small signatures/slow signing, 'f' = fast signing/large signatures.")]
            string Variant,

            [OSParameterAttribute(Description = "Self-describing SLH-DSA public key. Safe to share.")]
            out byte[] PublicKey,

            [OSParameterAttribute(Description = "Self-describing SLH-DSA secret key. Server actions only: keep it in an ODC Secret setting (Base64) or wrapped (encrypted) in an entity; never in client variables, screens, logs or REST responses.")]
            out byte[] SecretKey
        );

        /// <summary>
        /// Signs a message with an SLH-DSA secret key.
        /// </summary>
        /// <param name="SecretKey">SLH-DSA secret key.</param>
        /// <param name="Message">Message bytes to sign.</param>
        /// <param name="Context">Optional FIPS 205 context string (max 255 UTF-8 bytes).</param>
        /// <param name="Signature">Self-describing SLH-DSA signature.</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Message"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// <paramref name="SecretKey"/> is not a valid SLH-DSA secret key (wrong header, length, object type or family, or
        /// corrupted content), or <paramref name="Context"/> is longer than 255 UTF-8 bytes.
        /// </exception>
        /// <remarks>
        /// CPU-heavy: "s" variants take about 0.4-1 s per signature on a laptop and are slower on ODC. Authenticate and
        /// rate-limit any endpoint that triggers signing.
        /// </remarks>
        [OSAction(
            Description = "Signs a message with an SLH-DSA secret key. CPU-heavy: 's' variants take about 0.4-1 s per signature on a laptop ('f' variants about 20-60 ms) and are slower on ODC. Authenticate and rate-limit any endpoint that triggers signing.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void SlhDsa_Sign(
            [OSParameterAttribute(Description = "SLH-DSA secret key from SlhDsa_GenerateKeyPair. Server actions only.")]
            byte[] SecretKey,

            [OSParameterAttribute(Description = "Message bytes to sign (may be empty).")]
            byte[] Message,

            [OSParameterAttribute(Description = "Optional FIPS 205 context string (max 255 UTF-8 bytes). The same value is required to verify.")]
            string Context,

            [OSParameterAttribute(Description = "Self-describing SLH-DSA signature.")]
            out byte[] Signature
        );

        /// <summary>
        /// Verifies an SLH-DSA signature.
        /// </summary>
        /// <param name="PublicKey">SLH-DSA public key.</param>
        /// <param name="Message">Message bytes that were signed.</param>
        /// <param name="Signature">Signature from SlhDsa_Sign.</param>
        /// <param name="Context">Context string used when signing (empty if none).</param>
        /// <param name="IsValid">True if the signature is valid.</param>
        /// <exception cref="System.ArgumentNullException"><paramref name="PublicKey"/>, <paramref name="Signature"/> or <paramref name="Message"/> is null.</exception>
        /// <exception cref="System.ArgumentException">
        /// Malformed input: <paramref name="PublicKey"/> or <paramref name="Signature"/> has a wrong header, length, object
        /// type or family, or the public key is malformed; key and signature use different variants; or <paramref name="Context"/> is longer than
        /// 255 UTF-8 bytes. An invalid signature does not throw.
        /// </exception>
        /// <remarks>Verify only against a pinned or pre-registered public key, never one supplied in the same request.</remarks>
        [OSAction(
            Description = "Verifies an SLH-DSA signature. Returns False for an invalid signature; throws only on malformed input. Verify only against a pinned/pre-registered public key, never one supplied in the same request.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void SlhDsa_Verify(
            [OSParameterAttribute(Description = "SLH-DSA public key from SlhDsa_GenerateKeyPair.")]
            byte[] PublicKey,

            [OSParameterAttribute(Description = "Message bytes that were signed.")]
            byte[] Message,

            [OSParameterAttribute(Description = "Signature produced by SlhDsa_Sign.")]
            byte[] Signature,

            [OSParameterAttribute(Description = "Context string used when signing (empty if none).")]
            string Context,

            [OSParameterAttribute(Description = "True only if the signature is valid for this key, message and context.")]
            out bool IsValid
        );

        #endregion

        #region Benchmark

        /// <summary>
        /// Benchmarks every algorithm in this library plus an RSA-2048 baseline, within a 25 s time budget.
        /// Admin-only diagnostic: refused if another run started on the same instance less than 60 s ago.
        /// Call it only from role-restricted server logic, never from screens, anonymous flows or exposed APIs.
        /// </summary>
        /// <param name="Iterations">Iterations per operation (default 20 when 0 or negative, max 200). SLH-DSA is capped at 3, RSA key generation at 5.</param>
        /// <param name="Results">One row per operation/algorithm; rows not reached within the budget have Skipped = True.</param>
        /// <exception cref="System.InvalidOperationException">
        /// A previous run started on this instance less than 60 s ago ("Benchmark refused ..."), or an internal
        /// self-check failed because a signature just produced did not verify ("Benchmark self-check failed ...").
        /// </exception>
        /// <remarks>
        /// Always returns 41 rows in a fixed order: KEM, ML-DSA, the RSA-2048 baseline, then SLH-DSA (slowest last).
        /// The library does not log; timings are returned only in <paramref name="Results"/>.
        /// </remarks>
        [OSAction(
            Description = "ADMIN-ONLY diagnostic. Benchmarks KEM, ML-DSA, SLH-DSA and an RSA-2048 baseline on the ODC runtime. Stops at a 25 s budget (remaining rows skipped) and refuses a new run within 60 s of the previous one on the same instance. Call only from role-restricted logic; never from screens, anonymous flows or exposed APIs.",
            IconResourceName = "OutSystems.PostQuantumCrypto.resources.PostQuantumCrypto_icon.png"
        )]
        void Benchmark(
            [OSParameterAttribute(Description = "Iterations per operation (default 20 when 0 or negative, max 200). SLH-DSA is capped at 3 and RSA key generation at 5.")]
            int Iterations,

            [OSParameterAttribute(Description = "Benchmark rows: operation, algorithm, average/min/max milliseconds and output size.")]
            out List<BenchmarkResult> Results
        );

        #endregion
    }
}
