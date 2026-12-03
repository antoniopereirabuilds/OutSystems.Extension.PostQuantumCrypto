using System.Security.Cryptography;
using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Hybrid_Encrypt / Hybrid_Decrypt envelope tests: round trips for both KEM levels, envelope layout and size,
    /// tamper detection in every envelope region, wrong key, associated-data mismatch, and wrong-type input.
    /// </summary>
    public class HybridEncryptionTests
    {
        #region Helper Methods

        private static byte[] Decrypt(byte[] sk, byte[] envelope, byte[]? ad = null)
        {
            Sut.Hybrid_Decrypt(sk, envelope, ad!, out byte[] pt);
            return pt;
        }

        private static byte[] Encrypt(byte[] pk, byte[] pt, byte[]? ad = null)
        {
            Sut.Hybrid_Encrypt(pk, pt, ad!, out byte[] env);
            return env;
        }

        #endregion

        #region Round trip

        [Theory]
        // level, kem ciphertext body length (ML-KEM ct + ECDH epk)
        [InlineData("MLKEM768_X25519", 1088 + 32)]
        [InlineData("MLKEM1024_X448", 1568 + 56)]
        public void Hybrid_RoundTrip_WithAndWithoutAad(string level, int kemCtBody)
        {
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] pt = Bytes("Quantum-safe hello from ODC");
            byte[] ad = Bytes("order-42");

            byte[] env = Encrypt(pk, pt, ad);
            byte[] envNoAd = Encrypt(pk, pt);

            Assert.Equal(Header + kemCtBody + 12 + pt.Length + 16, env.Length);
            Assert.Equal(0x04, env[2]); // object type = envelope
            Assert.Equal(pt, Decrypt(sk, env, ad));
            Assert.Equal(pt, Decrypt(sk, envNoAd));
            Assert.Equal(pt, Decrypt(sk, envNoAd, Array.Empty<byte>())); // null and empty AD are equivalent
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(100_000)]
        public void Hybrid_RoundTrip_VariousPlaintextSizes(int size)
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            byte[] pt = RandomBytes(size);
            Assert.Equal(pt, Decrypt(sk, Encrypt(pk, pt)));
        }

        [Fact]
        public void Hybrid_Encrypt_SamePlaintextTwice_ProducesDifferentEnvelopes()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            byte[] pt = Bytes("same");
            Assert.NotEqual(Encrypt(pk, pt), Encrypt(pk, pt));
        }

        #endregion

        #region Tamper, wrong key, AAD mismatch

        [Theory]
        [InlineData(Header + 5)]                     // ML-KEM ciphertext
        [InlineData(Header + 1088 + 3)]              // ECDH ephemeral public key
        [InlineData(Header + 1088 + 32 + 2)]         // nonce
        [InlineData(Header + 1088 + 32 + 12 + 1)]    // AES-GCM ciphertext
        [InlineData(-1)]                             // GCM tag (last byte)
        public void Hybrid_Decrypt_TamperedEnvelope_ThrowsDecryptionFailed(int index)
        {
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Bytes("secret payload"));
            byte[] tampered = Flip(env, index < 0 ? env.Length - 1 : index);

            var ex = Assert.Throws<CryptographicException>(() => Decrypt(sk, tampered));
            Assert.StartsWith("Decryption failed", ex.Message);
        }

        [Fact]
        public void Hybrid_Decrypt_WrongSecretKey_ThrowsDecryptionFailed()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            Sut.Kem_GenerateKeyPair("", out _, out byte[] otherSk);
            byte[] env = Encrypt(pk, Bytes("for someone else"));

            Assert.Throws<CryptographicException>(() => Decrypt(otherSk, env));
        }

        [Fact]
        public void Hybrid_Decrypt_AssociatedDataMismatch_ThrowsDecryptionFailed()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Bytes("payload"), Bytes("context-A"));

            Assert.Throws<CryptographicException>(() => Decrypt(sk, env, Bytes("context-B")));
            Assert.Throws<CryptographicException>(() => Decrypt(sk, env));
        }

        [Fact]
        public void Hybrid_Decrypt_ErrorMessage_DoesNotLeakDetails()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Bytes("payload"));
            var ex = Assert.Throws<CryptographicException>(() => Decrypt(sk, Flip(env, env.Length - 1)));

            Assert.Equal(PostQuantumCrypto.DecryptionFailedMessage, ex.Message);
            Assert.Null(ex.InnerException);
        }

        #endregion

        #region Malformed / wrong-type input

        [Fact]
        public void Hybrid_Decrypt_TruncatedEnvelope_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Array.Empty<byte>());
            var ex = Assert.Throws<ArgumentException>(() => Decrypt(sk, env[..^1]));
            Assert.Contains("truncated", ex.Message);
        }

        [Fact]
        public void Hybrid_Decrypt_KemCiphertextPassedAsEnvelope_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out _);
            Assert.Throws<ArgumentException>(() => Decrypt(sk, ct));
        }

        [Fact]
        public void Hybrid_Decrypt_LevelMismatch_Throws()
        {
            Sut.Kem_GenerateKeyPair("MLKEM1024_X448", out byte[] pk1024, out _);
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out _, out byte[] sk768);
            byte[] env = Encrypt(pk1024, Bytes("x"));
            Assert.Throws<ArgumentException>(() => Decrypt(sk768, env));
        }

        [Fact]
        public void Hybrid_Encrypt_SignatureOrSlhKey_Throws()
        {
            Sut.Sign_GenerateKeyPair("MLDSA65", out byte[] signPk, out _);
            Sut.SlhDsa_GenerateKeyPair("SHA2_128f", out byte[] slhPk, out _);
            Assert.Throws<ArgumentException>(() => Encrypt(signPk, Bytes("x")));
            Assert.Throws<ArgumentException>(() => Encrypt(slhPk, Bytes("x")));
        }

        [Fact]
        public void Hybrid_Encrypt_SecretKeyAsRecipient_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out _, out byte[] sk);
            Assert.Throws<ArgumentException>(() => Encrypt(sk, Bytes("x")));
        }

        [Fact]
        public void Hybrid_Encrypt_PlaintextAbovePayloadLimit_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            var ex = Assert.Throws<ArgumentException>(() => Encrypt(pk, new byte[3_000_000]));
            Assert.Contains("payload limit", ex.Message);
        }

        [Fact]
        public void Hybrid_Encrypt_NullPlaintext_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            Assert.Throws<ArgumentNullException>(() => Encrypt(pk, null!));
        }

        #endregion

        #region X448 level, low-order key, corrupted secret key

        [Theory]
        [InlineData(Header + 5)]                     // ML-KEM-1024 ciphertext
        [InlineData(Header + 1568 + 3)]              // X448 ephemeral public key
        [InlineData(Header + 1568 + 56 + 2)]         // nonce
        [InlineData(Header + 1568 + 56 + 12 + 1)]    // AES-GCM ciphertext
        [InlineData(-1)]                             // GCM tag (last byte)
        [InlineData(1)]                              // header (algorithm id) -> rejected before decryption
        public void Hybrid_Decrypt_X448_TamperedEnvelope_Throws(int index)
        {
            Sut.Kem_GenerateKeyPair("MLKEM1024_X448", out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Bytes("level 5 payload"), Bytes("ad"));
            byte[] tampered = Flip(env, index < 0 ? env.Length - 1 : index);

            if (index == 1)
            {
                Assert.Throws<ArgumentException>(() => Decrypt(sk, tampered, Bytes("ad")));
                return;
            }
            var ex = Assert.Throws<CryptographicException>(() => Decrypt(sk, tampered, Bytes("ad")));
            Assert.Equal(PostQuantumCrypto.DecryptionFailedMessage, ex.Message);
        }

        [Theory]
        [InlineData("MLKEM768_X25519", 1088, 32)]
        [InlineData("MLKEM1024_X448", 1568, 56)]
        public void Hybrid_Decrypt_LowOrderEphemeralKey_ThrowsDecryptionFailed(string level, int ctMLen, int xLen)
        {
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Bytes("x"));
            Array.Clear(env, Header + ctMLen, xLen);

            var ex = Assert.Throws<CryptographicException>(() => Decrypt(sk, env));
            Assert.Equal(PostQuantumCrypto.DecryptionFailedMessage, ex.Message);
            Assert.Null(ex.InnerException);
        }

        [Fact]
        public void Hybrid_Decrypt_CorruptedSecretKey_ThrowsArgumentExceptionForSecretKey()
        {
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out byte[] pk, out byte[] sk);
            byte[] env = Encrypt(pk, Bytes("x"));
            // FIPS 203 dk = dk_PKE (1152) | ek (1184) | H(ek) (32) | z (32): corrupt H(ek).
            byte[] badSk = Flip(sk, Header + 1152 + 1184 + 3);

            var ex = Assert.Throws<ArgumentException>(() => Decrypt(badSk, env));
            Assert.Equal("SecretKey", ex.ParamName);
            Assert.Contains("malformed", ex.Message);
        }

        #endregion

        #region Payload boundary

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public void Hybrid_Encrypt_PayloadLimit_ExactBoundary(int adLength)
        {
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out byte[] pk, out byte[] sk);
            byte[] ad = new byte[adLength];
            const int minEnvelope = Header + 1088 + 32 + 12 + 16; // 1151
            // input (pk + plaintext + ad) + output (envelope = minEnvelope + plaintext) <= MaxPayloadBytes
            int max = (int)((PostQuantumCrypto.MaxPayloadBytes - pk.Length - adLength - minEnvelope) / 2);
            if (adLength == 0)
            {
                Assert.Equal(2_748_815, max);
            }

            byte[] pt = RandomBytes(max);
            byte[] env = Encrypt(pk, pt, ad);
            Assert.True(pk.Length + pt.Length + ad.Length + env.Length <= PostQuantumCrypto.MaxPayloadBytes);
            Assert.Equal(pt, Decrypt(sk, env, ad));

            var ex = Assert.Throws<ArgumentException>(() => Encrypt(pk, new byte[max + 1], ad));
            Assert.Contains("payload limit", ex.Message);
        }

        #endregion
    }
}
