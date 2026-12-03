using Org.BouncyCastle.Crypto;
using OutSystems.PostQuantumCrypto.Internal;
using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Internal AES-256-GCM helper (<see cref="Aead"/>): output offsets, empty plaintext, tag / AAD / key mismatch,
    /// and input shorter than the tag. Every failure must surface as <see cref="InvalidCipherTextException"/>, which
    /// Hybrid_Decrypt maps to its single fixed "Decryption failed" message.
    /// </summary>
    public class AeadTests
    {
        #region Helper Methods

        private static readonly byte[] Key = RandomBytes(32);
        private static readonly byte[] Nonce = RandomBytes(12);

        /// <summary>Encrypts into a buffer that starts with <paramref name="offset"/> padding bytes; returns ct+tag only.</summary>
        private static byte[] Seal(byte[] pt, byte[] aad, int offset = 0)
        {
            byte[] output = new byte[offset + pt.Length + 16];
            Aead.Encrypt(Key, Nonce, aad, pt, output, offset);
            return output[offset..];
        }

        #endregion

        #region Round trip

        [Theory]
        [InlineData(0, 0)]
        [InlineData(1, 0)]
        [InlineData(1000, 7)]
        public void Aead_RoundTrip_WithOffsets(int size, int offset)
        {
            byte[] pt = RandomBytes(size);
            byte[] aad = Bytes("aad");
            byte[] sealedBytes = Seal(pt, aad, offset);
            Assert.Equal(size + 16, sealedBytes.Length);

            byte[] input = new byte[offset + sealedBytes.Length];
            Buffer.BlockCopy(sealedBytes, 0, input, offset, sealedBytes.Length);

            Assert.Equal(pt, Aead.Decrypt(Key, Nonce, aad, input, offset, sealedBytes.Length));
        }

        #endregion

        #region Failures

        [Fact]
        public void Aead_Decrypt_TagMismatch_Throws()
        {
            byte[] c = Seal(Bytes("payload"), Bytes("aad"));
            byte[] bad = Flip(c, c.Length - 1);
            Assert.Throws<InvalidCipherTextException>(() => Aead.Decrypt(Key, Nonce, Bytes("aad"), bad, 0, bad.Length));
        }

        [Fact]
        public void Aead_Decrypt_AadMismatch_Throws()
        {
            byte[] c = Seal(Bytes("payload"), Bytes("aad"));
            Assert.Throws<InvalidCipherTextException>(() => Aead.Decrypt(Key, Nonce, Bytes("aaD"), c, 0, c.Length));
        }

        [Fact]
        public void Aead_Decrypt_WrongKey_Throws()
        {
            byte[] c = Seal(Bytes("payload"), Array.Empty<byte>());
            Assert.Throws<InvalidCipherTextException>(() => Aead.Decrypt(RandomBytes(32), Nonce, Array.Empty<byte>(), c, 0, c.Length));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(15)]
        public void Aead_Decrypt_InputShorterThanTag_Throws(int length)
        {
            Assert.Throws<InvalidCipherTextException>(() => Aead.Decrypt(Key, Nonce, Array.Empty<byte>(), new byte[length], 0, length));
        }

        #endregion
    }
}
