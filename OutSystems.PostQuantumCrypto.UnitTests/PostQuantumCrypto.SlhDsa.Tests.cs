using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// SLH-DSA (FIPS 205): one round trip per variant (asserting FIPS 205 sizes), plus tamper / context /
    /// wrong-key / wrong-type tests on the fast SHA2_128f variant to keep the suite quick.
    /// </summary>
    public class SlhDsaTests
    {
        private const string Fast = "SHA2_128f";

        #region Helper Methods

        private static bool Verify(byte[] pk, byte[] msg, byte[] sig, string ctx = "")
        {
            Sut.SlhDsa_Verify(pk, msg, sig, ctx, out bool ok);
            return ok;
        }

        private static byte[] SignMsg(byte[] sk, byte[] msg, string ctx = "")
        {
            Sut.SlhDsa_Sign(sk, msg, ctx, out byte[] sig);
            return sig;
        }

        #endregion

        #region Round trip and sizes (every variant once)

        [Theory]
        // variant, n (pk = 2n, sk = 4n), signature size
        [InlineData("SHA2_128s", 16, 7856)]
        [InlineData("SHA2_128f", 16, 17088)]
        [InlineData("SHA2_192s", 24, 16224)]
        [InlineData("SHA2_256s", 32, 29792)]
        [InlineData("SHAKE_128s", 16, 7856)]
        [InlineData("SHAKE_256f", 32, 49856)]
        public void SlhDsa_RoundTrip_VerifiesAndSizesAreFips205(string variant, int n, int sigLen)
        {
            Sut.SlhDsa_GenerateKeyPair(variant, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("Archive record signed for 30 years");

            byte[] sig = SignMsg(sk, msg, "archive");

            Assert.Equal(Header + 2 * n, pk.Length);
            Assert.Equal(Header + 4 * n, sk.Length);
            Assert.Equal(Header + sigLen, sig.Length);
            Assert.True(Verify(pk, msg, sig, "archive"));
        }

        [Fact]
        public void SlhDsa_GenerateKeyPair_EmptyVariant_DefaultsToSha2_128s()
        {
            Sut.SlhDsa_GenerateKeyPair("", out byte[] pk, out _);
            Assert.Equal(0x21, pk[1]);
        }

        #endregion

        #region Invalid signatures return false

        [Fact]
        public void SlhDsa_Verify_TamperedSignatureOrMessage_ReturnsFalse()
        {
            Sut.SlhDsa_GenerateKeyPair(Fast, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("message");
            byte[] sig = SignMsg(sk, msg);

            Assert.False(Verify(pk, msg, Flip(sig, Header + 20)));
            Assert.False(Verify(pk, msg, Flip(sig, sig.Length - 1)));
            Assert.False(Verify(pk, Bytes("messagE"), sig));
        }

        [Fact]
        public void SlhDsa_Verify_ContextMismatch_ReturnsFalse()
        {
            Sut.SlhDsa_GenerateKeyPair(Fast, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("message");
            byte[] sig = SignMsg(sk, msg, "ctx-1");

            Assert.False(Verify(pk, msg, sig, "ctx-2"));
            Assert.False(Verify(pk, msg, sig));
        }

        [Fact]
        public void SlhDsa_Verify_WrongPublicKey_ReturnsFalse()
        {
            Sut.SlhDsa_GenerateKeyPair(Fast, out _, out byte[] sk);
            Sut.SlhDsa_GenerateKeyPair(Fast, out byte[] otherPk, out _);
            byte[] msg = Bytes("message");
            Assert.False(Verify(otherPk, msg, SignMsg(sk, msg)));
        }

        #endregion

        #region Malformed / wrong-type input throws

        [Fact]
        public void SlhDsa_Sign_MlDsaSecretKey_Throws()
        {
            Sut.Sign_GenerateKeyPair("MLDSA65", out _, out byte[] mlDsaSk);
            var ex = Assert.Throws<ArgumentException>(() => SignMsg(mlDsaSk, Bytes("x")));
            Assert.Contains("SLH-DSA", ex.Message);
        }

        [Fact]
        public void SlhDsa_Sign_PublicKeyPassedAsSecret_Throws()
        {
            Sut.SlhDsa_GenerateKeyPair(Fast, out byte[] pk, out _);
            Assert.Throws<ArgumentException>(() => SignMsg(pk, Bytes("x")));
        }

        [Fact]
        public void SlhDsa_Verify_VariantMismatch_Throws()
        {
            Sut.SlhDsa_GenerateKeyPair(Fast, out _, out byte[] sk);
            Sut.SlhDsa_GenerateKeyPair("SHAKE_256f", out byte[] otherPk, out _);
            byte[] sig = SignMsg(sk, Bytes("x"));
            Assert.Throws<ArgumentException>(() => Verify(otherPk, Bytes("x"), sig));
        }

        [Fact]
        public void SlhDsa_GenerateKeyPair_UnknownVariant_Throws()
        {
            var ex = Assert.Throws<ArgumentException>(() => Sut.SlhDsa_GenerateKeyPair("SHA2_192f", out _, out _));
            Assert.Contains("SHA2_128s", ex.Message);
        }

        #endregion

        #region Context length boundary (UTF-8 bytes, not characters)

        [Fact]
        public void SlhDsa_MultibyteContext_255BytesAccepted_256BytesRejected()
        {
            Sut.SlhDsa_GenerateKeyPair(Fast, out byte[] pk, out byte[] sk);
            string ctx255 = new string('\u20ac', 85);        // 85 x 3 bytes = 255 UTF-8 bytes
            string ctx256 = new string('\u20ac', 85) + "x";  // 256 UTF-8 bytes

            byte[] sig = SignMsg(sk, Bytes("m"), ctx255);
            Assert.True(Verify(pk, Bytes("m"), sig, ctx255));

            Assert.Equal("Context", Assert.Throws<ArgumentException>(() => SignMsg(sk, Bytes("m"), ctx256)).ParamName);
            Assert.Equal("Context", Assert.Throws<ArgumentException>(() => Verify(pk, Bytes("m"), sig, ctx256)).ParamName);
        }

        #endregion
    }
}
