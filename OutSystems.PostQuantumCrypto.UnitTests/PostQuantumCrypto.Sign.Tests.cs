using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// ML-DSA signatures (hybrid MLDSA65_ED25519 / MLDSA87_ED448 and pure MLDSA65 / MLDSA87): round trips,
    /// FIPS 204 sizes, context handling, tamper detection in each hybrid half, wrong keys and wrong-type input.
    /// </summary>
    public class SignTests
    {
        public static TheoryData<string, int, int, int> Levels => new()
        {
            // level, pk, sk, sig  (= header + ML-DSA raw + EdDSA)
            { "MLDSA65_ED25519", Header + 1952 + 32, Header + 4032 + 32, Header + 3309 + 64 },
            { "MLDSA87_ED448",   Header + 2592 + 57, Header + 4896 + 57, Header + 4627 + 114 },
            { "MLDSA65",         Header + 1952,      Header + 4032,      Header + 3309 },
            { "MLDSA87",         Header + 2592,      Header + 4896,      Header + 4627 },
        };

        public static TheoryData<string> LevelNames => new() { "MLDSA65_ED25519", "MLDSA87_ED448", "MLDSA65", "MLDSA87" };

        #region Helper Methods

        private static bool Verify(byte[] pk, byte[] msg, byte[] sig, string ctx = "")
        {
            Sut.Verify(pk, msg, sig, ctx, out bool ok);
            return ok;
        }

        private static byte[] SignMsg(byte[] sk, byte[] msg, string ctx = "")
        {
            Sut.Sign(sk, msg, ctx, out byte[] sig);
            return sig;
        }

        #endregion

        #region Round trip and sizes

        [Theory]
        [MemberData(nameof(Levels))]
        public void Sign_RoundTrip_VerifiesAndSizesAreFips204(string level, int pkLen, int skLen, int sigLen)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("Contract #1234 approved");

            byte[] sig = SignMsg(sk, msg, "invoices");

            Assert.Equal(pkLen, pk.Length);
            Assert.Equal(skLen, sk.Length);
            Assert.Equal(sigLen, sig.Length);
            Assert.True(Verify(pk, msg, sig, "invoices"));
        }

        [Fact]
        public void Sign_GenerateKeyPair_EmptyLevel_DefaultsToMlDsa65Ed25519()
        {
            Sut.Sign_GenerateKeyPair("", out byte[] pk, out _);
            Assert.Equal(0x11, pk[1]);
            Assert.Equal(Header + 1952 + 32, pk.Length);
        }

        [Theory]
        [MemberData(nameof(LevelNames))]
        public void Sign_EmptyMessage_RoundTrips(string level)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] sig = SignMsg(sk, Array.Empty<byte>());
            Assert.True(Verify(pk, Array.Empty<byte>(), sig));
        }

        #endregion

        #region Invalid signatures return false

        [Theory]
        [MemberData(nameof(LevelNames))]
        public void Verify_TamperedMessage_ReturnsFalse(string level)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("pay 100");
            byte[] sig = SignMsg(sk, msg);
            Assert.False(Verify(pk, Bytes("pay 900"), sig));
        }

        [Theory]
        [MemberData(nameof(LevelNames))]
        public void Verify_TamperedSignatureBody_ReturnsFalse(string level)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("message");
            byte[] sig = SignMsg(sk, msg);
            Assert.False(Verify(pk, msg, Flip(sig, Header + 100)));
            Assert.False(Verify(pk, msg, Flip(sig, sig.Length - 1)));
        }

        [Theory]
        [MemberData(nameof(LevelNames))]
        public void Verify_WrongPublicKey_ReturnsFalse(string level)
        {
            Sut.Sign_GenerateKeyPair(level, out _, out byte[] sk);
            Sut.Sign_GenerateKeyPair(level, out byte[] otherPk, out _);
            byte[] msg = Bytes("message");
            Assert.False(Verify(otherPk, msg, SignMsg(sk, msg)));
        }

        [Theory]
        [MemberData(nameof(LevelNames))]
        public void Verify_ContextMismatch_ReturnsFalse(string level)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("message");
            byte[] sig = SignMsg(sk, msg, "context-A");

            Assert.False(Verify(pk, msg, sig, "context-B"));
            Assert.False(Verify(pk, msg, sig, ""));
            Assert.True(Verify(pk, msg, sig, "context-A"));
        }

        [Theory]
        [InlineData("MLDSA65_ED25519", 3309, 64)]
        [InlineData("MLDSA87_ED448", 4627, 114)]
        public void Verify_Hybrid_EitherHalfCorrupted_ReturnsFalse(string level, int pqSigLen, int edSigLen)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("both halves matter");
            byte[] sig = SignMsg(sk, msg);

            byte[] pqCorrupted = Flip(sig, Header + pqSigLen / 2);
            byte[] edCorrupted = Flip(sig, Header + pqSigLen + edSigLen / 2);

            Assert.True(Verify(pk, msg, sig));
            Assert.False(Verify(pk, msg, pqCorrupted));
            Assert.False(Verify(pk, msg, edCorrupted));
        }

        [Fact]
        public void Verify_Hybrid_SwappedClassicalHalfFromOtherKey_ReturnsFalse()
        {
            Sut.Sign_GenerateKeyPair("MLDSA65_ED25519", out byte[] pk, out byte[] sk);
            Sut.Sign_GenerateKeyPair("MLDSA65_ED25519", out _, out byte[] otherSk);
            byte[] msg = Bytes("mix and match");
            byte[] sig = SignMsg(sk, msg);
            byte[] otherSig = SignMsg(otherSk, msg);

            byte[] mixed = (byte[])sig.Clone();
            Array.Copy(otherSig, Header + 3309, mixed, Header + 3309, 64);

            Assert.False(Verify(pk, msg, mixed));
        }

        #endregion

        #region Malformed / wrong-type input throws

        [Fact]
        public void Sign_KemSecretKey_Throws()
        {
            Sut.Kem_GenerateKeyPair("", out _, out byte[] kemSk);
            var ex = Assert.Throws<ArgumentException>(() => SignMsg(kemSk, Bytes("x")));
            Assert.Contains("KEM", ex.Message);
        }

        [Fact]
        public void Sign_PublicKeyPassedAsSecret_Throws()
        {
            Sut.Sign_GenerateKeyPair("", out byte[] pk, out _);
            Assert.Throws<ArgumentException>(() => SignMsg(pk, Bytes("x")));
        }

        [Fact]
        public void Sign_SlhDsaSecretKey_Throws()
        {
            Sut.SlhDsa_GenerateKeyPair("SHA2_128f", out _, out byte[] slhSk);
            Assert.Throws<ArgumentException>(() => SignMsg(slhSk, Bytes("x")));
        }

        [Fact]
        public void Verify_SecretKeyPassedAsPublic_Throws()
        {
            Sut.Sign_GenerateKeyPair("", out _, out byte[] sk);
            byte[] sig = SignMsg(sk, Bytes("x"));
            Assert.Throws<ArgumentException>(() => Verify(sk, Bytes("x"), sig));
        }

        [Fact]
        public void Verify_SignatureFromDifferentLevel_Throws()
        {
            Sut.Sign_GenerateKeyPair("MLDSA65", out byte[] pk65, out _);
            Sut.Sign_GenerateKeyPair("MLDSA87", out _, out byte[] sk87);
            byte[] sig87 = SignMsg(sk87, Bytes("x"));
            Assert.Throws<ArgumentException>(() => Verify(pk65, Bytes("x"), sig87));
        }

        [Fact]
        public void Verify_TruncatedSignature_Throws()
        {
            Sut.Sign_GenerateKeyPair("", out byte[] pk, out byte[] sk);
            byte[] sig = SignMsg(sk, Bytes("x"));
            Assert.Throws<ArgumentException>(() => Verify(pk, Bytes("x"), sig[..^1]));
        }

        [Fact]
        public void Sign_ContextLongerThan255Bytes_Throws()
        {
            Sut.Sign_GenerateKeyPair("", out _, out byte[] sk);
            Assert.Throws<ArgumentException>(() => SignMsg(sk, Bytes("x"), new string('a', 256)));
        }

        [Fact]
        public void Sign_UnknownLevel_Throws()
        {
            Assert.Throws<ArgumentException>(() => Sut.Sign_GenerateKeyPair("MLDSA44", out _, out _));
        }

        #endregion

        #region Context length boundary (UTF-8 bytes, not characters)

        [Theory]
        [InlineData("MLDSA65_ED25519")]
        [InlineData("MLDSA65")]
        public void Sign_MultibyteContext_255BytesAccepted_256BytesRejected(string level)
        {
            Sut.Sign_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            string ctx255 = new string('\u00e9', 127) + "a";   // 127 x 2 bytes + 1 = 255 UTF-8 bytes (128 chars)
            string ctx256 = new string('\u00e9', 128);         // 256 UTF-8 bytes (128 chars)
            Assert.Equal(255, System.Text.Encoding.UTF8.GetByteCount(ctx255));
            Assert.Equal(256, System.Text.Encoding.UTF8.GetByteCount(ctx256));

            byte[] sig = SignMsg(sk, Bytes("m"), ctx255);
            Assert.True(Verify(pk, Bytes("m"), sig, ctx255));

            var signEx = Assert.Throws<ArgumentException>(() => SignMsg(sk, Bytes("m"), ctx256));
            Assert.Equal("Context", signEx.ParamName);
            var verifyEx = Assert.Throws<ArgumentException>(() => Verify(pk, Bytes("m"), sig, ctx256));
            Assert.Equal("Context", verifyEx.ParamName);
        }

        #endregion
    }
}
