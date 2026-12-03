using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using OutSystems.PostQuantumCrypto.Internal;

namespace OutSystems.PostQuantumCrypto
{
    /// <summary>
    /// Implementation of <see cref="IPostQuantumCrypto"/>. Stateless and thread-safe: every call builds its own
    /// BouncyCastle objects; the only static state is a shared <c>SecureRandom</c> and immutable algorithm tables.
    /// Secret keys, shared secrets and plaintexts are never logged, cached or included in error messages.
    /// </summary>
    public class PostQuantumCrypto : IPostQuantumCrypto
    {
        /// <summary>Conservative ODC external logic payload limit (input + output), in bytes.</summary>
        internal const long MaxPayloadBytes = 5_500_000;

        /// <summary>Generic, detail-free message for any envelope decryption/authentication failure.</summary>
        internal const string DecryptionFailedMessage =
            "Decryption failed: authentication failed. The secret key is wrong, the envelope was modified, or the associated data does not match.";

        #region Hybrid KEM

        /// <summary>Generates a hybrid ML-KEM + ECDH key pair.</summary>
        /// <param name="Level">"MLKEM768_X25519" (default when empty) or "MLKEM1024_X448".</param>
        /// <param name="PublicKey">Self-describing public key.</param>
        /// <param name="SecretKey">Self-describing secret key.</param>
        /// <exception cref="ArgumentException">Unsupported <paramref name="Level"/>.</exception>
        public void Kem_GenerateKeyPair(string Level, out byte[] PublicKey, out byte[] SecretKey)
        {
            PublicKey = Array.Empty<byte>();
            SecretKey = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Resolve(AlgorithmFamily.Kem, Level, nameof(Level));
            HybridKem.GenerateKeyPair(spec, out PublicKey, out SecretKey);
        }

        /// <summary>Encapsulates a fresh 32-byte shared secret to a hybrid public key.</summary>
        /// <param name="PublicKey">Recipient hybrid KEM public key.</param>
        /// <param name="Ciphertext">Self-describing KEM ciphertext.</param>
        /// <param name="SharedSecret">32-byte combined shared secret.</param>
        /// <exception cref="ArgumentNullException"><paramref name="PublicKey"/> is null.</exception>
        /// <exception cref="ArgumentException"><paramref name="PublicKey"/> is not a valid hybrid KEM public key.</exception>
        public void Kem_Encapsulate(byte[] PublicKey, out byte[] Ciphertext, out byte[] SharedSecret)
        {
            Ciphertext = Array.Empty<byte>();
            SharedSecret = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Parse(PublicKey, nameof(PublicKey), AlgorithmFamily.Kem, ObjectType.PublicKey);
            HybridKem.EncapsulationResult result = HybridKem.Encapsulate(spec, PublicKey);

            byte[] ct = new byte[spec.KemCiphertextLength];
            Format.WriteHeader(ct, spec, ObjectType.KemCiphertext);
            Buffer.BlockCopy(result.CiphertextBody, 0, ct, Format.HeaderLength, result.CiphertextBody.Length);

            Ciphertext = ct;
            SharedSecret = result.SharedSecret;
        }

        /// <summary>Recovers the 32-byte shared secret from a KEM ciphertext.</summary>
        /// <param name="SecretKey">Hybrid KEM secret key.</param>
        /// <param name="Ciphertext">KEM ciphertext from Kem_Encapsulate.</param>
        /// <param name="SharedSecret">32-byte combined shared secret.</param>
        /// <exception cref="ArgumentNullException">An input is null.</exception>
        /// <exception cref="ArgumentException">Malformed or corrupted key or ciphertext, level mismatch, or a low-order ECDH ephemeral key (ParamName "Ciphertext").</exception>
        public void Kem_Decapsulate(byte[] SecretKey, byte[] Ciphertext, out byte[] SharedSecret)
        {
            SharedSecret = Array.Empty<byte>();

            AlgorithmSpec keySpec = Format.Parse(SecretKey, nameof(SecretKey), AlgorithmFamily.Kem, ObjectType.SecretKey);
            AlgorithmSpec ctSpec = Format.Parse(Ciphertext, nameof(Ciphertext), AlgorithmFamily.Kem, ObjectType.KemCiphertext);
            EnsureSameAlgorithm(keySpec, ctSpec, nameof(SecretKey), nameof(Ciphertext));

            SharedSecret = HybridKem.Decapsulate(keySpec, SecretKey, Ciphertext.AsSpan(Format.HeaderLength));
        }

        #endregion

        #region Hybrid envelope encryption

        /// <summary>Encrypts data with hybrid KEM + AES-256-GCM into a self-describing envelope.</summary>
        /// <param name="RecipientPublicKey">Recipient hybrid KEM public key.</param>
        /// <param name="Plaintext">Data to encrypt.</param>
        /// <param name="AssociatedData">Optional authenticated associated data.</param>
        /// <param name="Envelope">header | KEM ciphertext | nonce | ciphertext + tag.</param>
        /// <exception cref="ArgumentNullException"><paramref name="RecipientPublicKey"/> or <paramref name="Plaintext"/> is null.</exception>
        /// <exception cref="ArgumentException">Invalid public key, or input + output above <see cref="MaxPayloadBytes"/> (ParamName "Plaintext").</exception>
        public void Hybrid_Encrypt(byte[] RecipientPublicKey, byte[] Plaintext, byte[] AssociatedData, out byte[] Envelope)
        {
            Envelope = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Parse(RecipientPublicKey, nameof(RecipientPublicKey), AlgorithmFamily.Kem, ObjectType.PublicKey);
            ArgumentNullException.ThrowIfNull(Plaintext);
            byte[] ad = AssociatedData ?? Array.Empty<byte>();

            long envelopeLength = (long)spec.MinEnvelopeLength + Plaintext.Length;
            long total = RecipientPublicKey.Length + Plaintext.LongLength + ad.LongLength + envelopeLength;
            if (total > MaxPayloadBytes)
            {
                throw new ArgumentException(
                    $"Plaintext too large: input + output would be about {total} bytes, above the ODC external logic payload limit (~5.5 MB). Split the data or encrypt a reference to external storage.",
                    nameof(Plaintext));
            }

            HybridKem.EncapsulationResult kem = HybridKem.Encapsulate(spec, RecipientPublicKey);
            try
            {
                byte[] envelope = new byte[envelopeLength];
                Format.WriteHeader(envelope, spec, ObjectType.Envelope);
                int o = Format.HeaderLength;
                Buffer.BlockCopy(kem.CiphertextBody, 0, envelope, o, kem.CiphertextBody.Length);
                o += kem.CiphertextBody.Length;

                byte[] nonce = new byte[Format.NonceLength];
                Rng.Instance.NextBytes(nonce);
                Buffer.BlockCopy(nonce, 0, envelope, o, nonce.Length);
                o += nonce.Length;

                Aead.Encrypt(kem.SharedSecret, nonce, BuildAad(envelope, ad), Plaintext, envelope, o);
                Envelope = envelope;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kem.SharedSecret);
            }
        }

        /// <summary>Decrypts an envelope produced by Hybrid_Encrypt.</summary>
        /// <param name="SecretKey">Recipient hybrid KEM secret key.</param>
        /// <param name="Envelope">Envelope from Hybrid_Encrypt.</param>
        /// <param name="AssociatedData">Associated data used at encryption (empty if none).</param>
        /// <param name="Plaintext">Decrypted data.</param>
        /// <exception cref="CryptographicException">Wrong key, tampered envelope or associated data mismatch.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Envelope"/> is null.</exception>
        /// <exception cref="ArgumentException">Malformed or corrupted key, malformed or truncated envelope, or level mismatch.</exception>
        public void Hybrid_Decrypt(byte[] SecretKey, byte[] Envelope, byte[] AssociatedData, out byte[] Plaintext)
        {
            Plaintext = Array.Empty<byte>();

            AlgorithmSpec keySpec = Format.Parse(SecretKey, nameof(SecretKey), AlgorithmFamily.Kem, ObjectType.SecretKey);
            AlgorithmSpec envSpec = Format.Parse(Envelope, nameof(Envelope), AlgorithmFamily.Kem, ObjectType.Envelope);
            EnsureSameAlgorithm(keySpec, envSpec, nameof(SecretKey), nameof(Envelope));
            byte[] ad = AssociatedData ?? Array.Empty<byte>();

            int o = Format.HeaderLength;
            int ctBodyLength = envSpec.KemCiphertextBodyLength;
            byte[]? key = null;
            try
            {
                key = HybridKem.Decapsulate(keySpec, SecretKey, Envelope.AsSpan(o, ctBodyLength));
                o += ctBodyLength;
                byte[] nonce = Envelope.AsSpan(o, Format.NonceLength).ToArray();
                o += Format.NonceLength;

                Plaintext = Aead.Decrypt(key, nonce, BuildAad(Envelope, ad), Envelope, o, Envelope.Length - o);
            }
            catch (ArgumentException ex) when (ex.ParamName != nameof(SecretKey))
            {
                // Invalid ephemeral key inside the envelope = tampering; do not leak which part failed.
                throw new CryptographicException(DecryptionFailedMessage);
            }
            catch (Org.BouncyCastle.Crypto.InvalidCipherTextException)
            {
                throw new CryptographicException(DecryptionFailedMessage);
            }
            finally
            {
                if (key != null)
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }

        /// <summary>GCM AAD = envelope header (3 bytes, fixed) | caller associated data.</summary>
        private static byte[] BuildAad(byte[] envelope, byte[] associatedData)
        {
            byte[] aad = new byte[Format.HeaderLength + associatedData.Length];
            Buffer.BlockCopy(envelope, 0, aad, 0, Format.HeaderLength);
            Buffer.BlockCopy(associatedData, 0, aad, Format.HeaderLength, associatedData.Length);
            return aad;
        }

        #endregion

        #region ML-DSA signatures

        /// <summary>Generates an ML-DSA (optionally hybrid EdDSA) key pair.</summary>
        /// <param name="Level">"MLDSA65_ED25519" (default when empty), "MLDSA87_ED448", "MLDSA65" or "MLDSA87".</param>
        /// <param name="PublicKey">Self-describing verification key.</param>
        /// <param name="SecretKey">Self-describing signing key.</param>
        /// <exception cref="ArgumentException">Unsupported <paramref name="Level"/>.</exception>
        public void Sign_GenerateKeyPair(string Level, out byte[] PublicKey, out byte[] SecretKey)
        {
            PublicKey = Array.Empty<byte>();
            SecretKey = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Resolve(AlgorithmFamily.MlDsa, Level, nameof(Level));
            HybridSigner.GenerateKeyPair(spec, out PublicKey, out SecretKey);
        }

        /// <summary>Signs a message.</summary>
        /// <param name="SecretKey">Signing key.</param>
        /// <param name="Message">Message to sign.</param>
        /// <param name="Context">Optional context (max 255 UTF-8 bytes).</param>
        /// <param name="Signature">Self-describing signature.</param>
        /// <exception cref="ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Message"/> is null.</exception>
        /// <exception cref="ArgumentException">Malformed or corrupted signing key, or <paramref name="Context"/> longer than 255 UTF-8 bytes.</exception>
        public void Sign(byte[] SecretKey, byte[] Message, string Context, out byte[] Signature)
        {
            Signature = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Parse(SecretKey, nameof(SecretKey), AlgorithmFamily.MlDsa, ObjectType.SecretKey);
            ArgumentNullException.ThrowIfNull(Message);
            byte[] ctx = Format.EncodeContext(Context, nameof(Context));

            Signature = HybridSigner.Sign(spec, SecretKey, Message, ctx);
        }

        /// <summary>Verifies a signature (hybrid: both halves must verify).</summary>
        /// <param name="PublicKey">Verification key.</param>
        /// <param name="Message">Signed message.</param>
        /// <param name="Signature">Signature to check.</param>
        /// <param name="Context">Context used when signing.</param>
        /// <param name="IsValid">True only if valid.</param>
        /// <exception cref="ArgumentNullException">An input is null.</exception>
        /// <exception cref="ArgumentException">Malformed key or signature, level mismatch, or <paramref name="Context"/> longer than 255 UTF-8 bytes. An invalid signature returns False instead.</exception>
        public void Verify(byte[] PublicKey, byte[] Message, byte[] Signature, string Context, out bool IsValid)
        {
            IsValid = false;

            AlgorithmSpec keySpec = Format.Parse(PublicKey, nameof(PublicKey), AlgorithmFamily.MlDsa, ObjectType.PublicKey);
            AlgorithmSpec sigSpec = Format.Parse(Signature, nameof(Signature), AlgorithmFamily.MlDsa, ObjectType.Signature);
            EnsureSameAlgorithm(keySpec, sigSpec, nameof(PublicKey), nameof(Signature));
            ArgumentNullException.ThrowIfNull(Message);
            byte[] ctx = Format.EncodeContext(Context, nameof(Context));

            IsValid = HybridSigner.Verify(keySpec, PublicKey, Message, Signature, ctx);
        }

        #endregion

        #region SLH-DSA signatures

        /// <summary>Generates an SLH-DSA key pair.</summary>
        /// <param name="Variant">SLH-DSA parameter set (default "SHA2_128s").</param>
        /// <param name="PublicKey">Self-describing public key.</param>
        /// <param name="SecretKey">Self-describing secret key.</param>
        /// <exception cref="ArgumentException">Unsupported <paramref name="Variant"/>.</exception>
        public void SlhDsa_GenerateKeyPair(string Variant, out byte[] PublicKey, out byte[] SecretKey)
        {
            PublicKey = Array.Empty<byte>();
            SecretKey = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Resolve(AlgorithmFamily.SlhDsa, Variant, nameof(Variant));
            SlhDsaEngine.GenerateKeyPair(spec, out PublicKey, out SecretKey);
        }

        /// <summary>Signs a message with SLH-DSA.</summary>
        /// <param name="SecretKey">SLH-DSA secret key.</param>
        /// <param name="Message">Message to sign.</param>
        /// <param name="Context">Optional context (max 255 UTF-8 bytes).</param>
        /// <param name="Signature">Self-describing signature.</param>
        /// <exception cref="ArgumentNullException"><paramref name="SecretKey"/> or <paramref name="Message"/> is null.</exception>
        /// <exception cref="ArgumentException">Malformed or corrupted secret key, or <paramref name="Context"/> longer than 255 UTF-8 bytes.</exception>
        public void SlhDsa_Sign(byte[] SecretKey, byte[] Message, string Context, out byte[] Signature)
        {
            Signature = Array.Empty<byte>();

            AlgorithmSpec spec = Format.Parse(SecretKey, nameof(SecretKey), AlgorithmFamily.SlhDsa, ObjectType.SecretKey);
            ArgumentNullException.ThrowIfNull(Message);
            byte[] ctx = Format.EncodeContext(Context, nameof(Context));

            Signature = SlhDsaEngine.Sign(spec, SecretKey, Message, ctx);
        }

        /// <summary>Verifies an SLH-DSA signature.</summary>
        /// <param name="PublicKey">SLH-DSA public key.</param>
        /// <param name="Message">Signed message.</param>
        /// <param name="Signature">Signature to check.</param>
        /// <param name="Context">Context used when signing.</param>
        /// <param name="IsValid">True only if valid.</param>
        /// <exception cref="ArgumentNullException">An input is null.</exception>
        /// <exception cref="ArgumentException">Malformed key or signature, variant mismatch, or <paramref name="Context"/> longer than 255 UTF-8 bytes. An invalid signature returns False instead.</exception>
        public void SlhDsa_Verify(byte[] PublicKey, byte[] Message, byte[] Signature, string Context, out bool IsValid)
        {
            IsValid = false;

            AlgorithmSpec keySpec = Format.Parse(PublicKey, nameof(PublicKey), AlgorithmFamily.SlhDsa, ObjectType.PublicKey);
            AlgorithmSpec sigSpec = Format.Parse(Signature, nameof(Signature), AlgorithmFamily.SlhDsa, ObjectType.Signature);
            EnsureSameAlgorithm(keySpec, sigSpec, nameof(PublicKey), nameof(Signature));
            ArgumentNullException.ThrowIfNull(Message);
            byte[] ctx = Format.EncodeContext(Context, nameof(Context));

            IsValid = SlhDsaEngine.Verify(keySpec, PublicKey, Message, Signature, ctx);
        }

        #endregion

        #region Benchmark

        /// <summary>
        /// Runs the benchmark with the default 25 s budget. Admin-only diagnostic: refused with
        /// <see cref="InvalidOperationException"/> if another run started on this instance less than 60 s ago.
        /// </summary>
        /// <param name="Iterations">Iterations per operation (default 20 when 0 or negative, max 200; SLH-DSA capped at 3, RSA key generation at 5).</param>
        /// <param name="Results">41 benchmark rows (measured or Skipped = True once the 25 s budget is exhausted).</param>
        /// <exception cref="InvalidOperationException">A previous run started less than 60 s ago on this instance, or an internal signature self-check failed.</exception>
        public void Benchmark(int Iterations, out List<BenchmarkResult> Results)
        {
            Results = new List<BenchmarkResult>();

            if (!BenchmarkThrottle.TryAcquire(out TimeSpan retryAfter))
            {
                throw new InvalidOperationException(
                    $"Benchmark refused: a run started less than {(int)BenchmarkThrottle.MinInterval.TotalSeconds} s ago on this instance. " +
                    $"Try again in about {Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds))} s. " +
                    "Benchmark is an admin-only diagnostic: call it only from role-restricted server logic.");
            }

            Results = BenchmarkRunner.Run(this, Iterations, BenchmarkRunner.DefaultBudget);
        }

        #endregion

        private static void EnsureSameAlgorithm(AlgorithmSpec a, AlgorithmSpec b, string nameA, string nameB)
        {
            if (a.Id != b.Id)
            {
                throw new ArgumentException($"{nameA} is {a.Name} but {nameB} is {b.Name}; they must use the same algorithm.", nameB);
            }
        }
    }
}
