using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Hybrid KEM (ML-KEM + X25519/X448): key generation, encapsulation/decapsulation round trips,
    /// FIPS 203 sizes, implicit rejection with wrong keys, and rejection of malformed / wrong-type input.
    /// </summary>
    public class KemTests
    {
        #region Round trip and sizes

        [Theory]
        // level, pk, sk, ct  (= header + ML-KEM raw + ECDH)
        [InlineData("MLKEM768_X25519", Header + 1184 + 32, Header + 2400 + 32, Header + 1088 + 32)]
        [InlineData("MLKEM1024_X448", Header + 1568 + 56, Header + 3168 + 56, Header + 1568 + 56)]
        public void Kem_RoundTrip_SharedSecretsMatchAndSizesAreFips203(string level, int pkLen, int skLen, int ctLen)
        {
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out byte[] ss1);
            Sut.Kem_Decapsulate(sk, ct, out byte[] ss2);

            Assert.Equal(pkLen, pk.Length);
            Assert.Equal(skLen, sk.Length);
            Assert.Equal(ctLen, ct.Length);
            Assert.Equal(32, ss1.Length);
            Assert.Equal(ss1, ss2);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData(null)]
        public void Kem_GenerateKeyPair_EmptyLevel_DefaultsToMlKem768X25519(string? level)
        {
            Sut.Kem_GenerateKeyPair(level!, out byte[] pk, out byte[] sk);

            Assert.Equal(Header + 1184 + 32, pk.Length);
            Assert.Equal(new byte[] { 0x01, 0x01, 0x01 }, pk[..3]);
            Assert.Equal(new byte[] { 0x01, 0x01, 0x02 }, sk[..3]);
        }

        [Fact]
        public void Kem_GenerateKeyPair_LevelIsCaseInsensitive()
        {
            Sut.Kem_GenerateKeyPair("mlkem1024_x448", out byte[] pk, out _);
            Assert.Equal(0x02, pk[1]);
        }

        [Fact]
        public void Kem_Encapsulate_TwiceToSameKey_ProducesDifferentSecrets()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            Sut.Kem_Encapsulate(pk, out byte[] ct1, out byte[] ss1);
            Sut.Kem_Encapsulate(pk, out byte[] ct2, out byte[] ss2);

            Assert.NotEqual(ct1, ct2);
            Assert.NotEqual(ss1, ss2);
        }

        #endregion

        #region Wrong key / tampering

        [Theory]
        [InlineData("MLKEM768_X25519")]
        [InlineData("MLKEM1024_X448")]
        public void Kem_Decapsulate_WrongSecretKey_YieldsDifferentSecret(string level)
        {
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out _);
            Sut.Kem_GenerateKeyPair(level, out _, out byte[] otherSk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out byte[] ss);

            Sut.Kem_Decapsulate(otherSk, ct, out byte[] wrong);

            Assert.Equal(32, wrong.Length);
            Assert.NotEqual(ss, wrong);
        }

        [Theory]
        [InlineData(Header + 10)]          // inside ML-KEM ciphertext
        [InlineData(Header + 1088 + 5)]    // inside X25519 ephemeral public key
        public void Kem_Decapsulate_TamperedCiphertext_YieldsDifferentSecret(int index)
        {
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out byte[] pk, out byte[] sk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out byte[] ss);

            Sut.Kem_Decapsulate(sk, Flip(ct, index), out byte[] tampered);

            Assert.NotEqual(ss, tampered);
        }

        #endregion

        #region Malformed / wrong-type input

        [Fact]
        public void Kem_GenerateKeyPair_UnknownLevel_Throws()
        {
            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_GenerateKeyPair("MLKEM512", out _, out _));
            Assert.Contains("MLKEM768_X25519", ex.Message);
        }

        [Fact]
        public void Kem_Encapsulate_SecretKeyPassedAsPublicKey_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out _, out byte[] sk);
            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(sk, out _, out _));
            Assert.Contains("secret key", ex.Message);
        }

        [Fact]
        public void Kem_Decapsulate_PublicKeyPassedAsSecretKey_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out _);
            Assert.Throws<ArgumentException>(() => Sut.Kem_Decapsulate(pk, ct, out _));
        }

        [Fact]
        public void Kem_Encapsulate_SignaturePublicKey_Throws()
        {
            Sut.Sign_GenerateKeyPair("", out byte[] signPk, out _);
            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(signPk, out _, out _));
            Assert.Contains("ML-DSA", ex.Message);
        }

        [Fact]
        public void Kem_Decapsulate_LevelMismatch_Throws()
        {
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out _, out byte[] sk768);
            Sut.Kem_GenerateKeyPair("MLKEM1024_X448", out byte[] pk1024, out _);
            Sut.Kem_Encapsulate(pk1024, out byte[] ct1024, out _);

            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Decapsulate(sk768, ct1024, out _));
            Assert.Contains("same algorithm", ex.Message);
        }

        [Fact]
        public void Kem_Decapsulate_TruncatedCiphertext_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out _);
            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Decapsulate(sk, ct[..^1], out _));
            Assert.Contains("invalid length", ex.Message);
        }

        [Fact]
        public void Kem_Encapsulate_NullOrEmpty_Throws()
        {
            Assert.Throws<ArgumentNullException>(() => Sut.Kem_Encapsulate(null!, out _, out _));
            Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(Array.Empty<byte>(), out _, out _));
        }

        [Fact]
        public void Kem_Encapsulate_BadVersionOrUnknownAlgorithm_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            byte[] badVersion = (byte[])pk.Clone(); badVersion[0] = 0x02;
            byte[] badAlg = (byte[])pk.Clone(); badAlg[1] = 0x7F;

            Assert.Contains("format version", Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(badVersion, out _, out _)).Message);
            Assert.Contains("unknown algorithm", Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(badAlg, out _, out _)).Message);
        }

        [Fact]
        public void Kem_Encapsulate_AllZeroX25519PublicKey_Throws()
        {
            Sut.Kem_GenerateKeyPair("MLKEM768_X25519", out byte[] pk, out _);
            Array.Clear(pk, Header + 1184, 32);
            Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(pk, out _, out _));
        }

        #endregion

        #region Low-order ECDH ephemeral key

        [Theory]
        // level, ML-KEM ciphertext length, ECDH length, first byte of the low-order u-coordinate (0 or 1; rest zero)
        [InlineData("MLKEM768_X25519", 1088, 32, 0x00)]
        [InlineData("MLKEM768_X25519", 1088, 32, 0x01)]
        [InlineData("MLKEM1024_X448", 1568, 56, 0x00)]
        [InlineData("MLKEM1024_X448", 1568, 56, 0x01)]
        public void Kem_Decapsulate_LowOrderEphemeralKey_ThrowsArgumentException(string level, int ctMLen, int xLen, byte u0)
        {
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out _);
            Array.Clear(ct, Header + ctMLen, xLen);
            ct[Header + ctMLen] = u0;

            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Decapsulate(sk, ct, out _));
            Assert.Equal("Ciphertext", ex.ParamName);
            Assert.Contains("ECDH ephemeral public key", ex.Message);
        }

        #endregion
    }
}
