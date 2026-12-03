using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Error-message hygiene: parse errors never echo header byte values (a secret key passed in the wrong
    /// parameter must not leak bytes into logs), and unknown Level / Variant text is never reflected back
    /// (log forging); the valid values are listed instead.
    /// </summary>
    public class FormatErrorTests
    {
        #region Header bytes are not echoed

        [Fact]
        public void Parse_BadVersion_DoesNotEchoByteValue()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            byte[] bad = (byte[])pk.Clone();
            bad[0] = 0xEE;

            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(bad, out _, out _));
            Assert.Contains("format version", ex.Message);
            Assert.DoesNotContain("238", ex.Message);
            Assert.DoesNotContain("EE", ex.Message);
        }

        [Fact]
        public void Parse_UnknownAlgorithmId_DoesNotEchoByteValue()
        {
            Sut.Kem_GenerateKeyPair("", out byte[] pk, out _);
            byte[] bad = (byte[])pk.Clone();
            bad[1] = 0x7B;

            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(bad, out _, out _));
            Assert.Contains("unknown algorithm", ex.Message);
            Assert.DoesNotContain("7B", ex.Message);
            Assert.DoesNotContain("123", ex.Message);
        }

        [Fact]
        public void Parse_UnknownObjectType_DoesNotEchoByteValue()
        {
            Sut.Kem_GenerateKeyPair("", out _, out byte[] sk);
            byte[] bad = (byte[])sk.Clone();
            bad[2] = 0x5A;

            var ex = Assert.Throws<ArgumentException>(() => Sut.Kem_Encapsulate(bad, out _, out _));
            Assert.Contains("unknown object type", ex.Message);
            Assert.DoesNotContain("5A", ex.Message);
            Assert.DoesNotContain("90", ex.Message);
        }

        #endregion

        #region Caller text is not reflected

        [Theory]
        [InlineData("MLKEM512\r\n2026-12-03 ERROR forged log line")]
        [InlineData("<script>alert(1)</script>")]
        public void Resolve_UnknownLevel_DoesNotReflectInput_ListsValidValues(string level)
        {
            var kem = Assert.Throws<ArgumentException>(() => Sut.Kem_GenerateKeyPair(level, out _, out _));
            var sign = Assert.Throws<ArgumentException>(() => Sut.Sign_GenerateKeyPair(level, out _, out _));
            var slh = Assert.Throws<ArgumentException>(() => Sut.SlhDsa_GenerateKeyPair(level, out _, out _));

            foreach (var ex in new[] { kem, sign, slh })
            {
                Assert.DoesNotContain("forged", ex.Message);
                Assert.DoesNotContain("script", ex.Message);
                Assert.DoesNotContain("\n", ex.Message);
            }
            Assert.Contains("MLKEM768_X25519, MLKEM1024_X448", kem.Message);
            Assert.Equal("Level", kem.ParamName);
            Assert.Contains("MLDSA65_ED25519, MLDSA87_ED448, MLDSA65, MLDSA87", sign.Message);
            Assert.Contains("SHA2_128s, SHA2_128f, SHA2_192s, SHA2_256s, SHAKE_128s, SHAKE_256f", slh.Message);
            Assert.Equal("Variant", slh.ParamName);
        }

        #endregion
    }
}
