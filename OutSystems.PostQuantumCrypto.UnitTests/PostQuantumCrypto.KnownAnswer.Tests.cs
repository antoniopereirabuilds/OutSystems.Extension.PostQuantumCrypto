using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using static OutSystems.PostQuantumCrypto.UnitTests.TestHelpers;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Known-answer and wire-format regression tests. Round-trip tests cannot catch a change that alters encapsulation
    /// and decapsulation (or signing and verification) together; these tests can:
    /// <list type="bullet">
    /// <item>the KEM combiner and the envelope are recomputed independently from the README specification, using
    /// BouncyCastle primitives directly plus .NET <see cref="HKDF"/> and <see cref="AesGcm"/>, never the library's internals;</item>
    /// <item>the hybrid signature message M' is rebuilt from the README and each half verified directly;</item>
    /// <item>checked-in frozen vectors (<see cref="FrozenVectors"/>) must keep decrypting / verifying;</item>
    /// <item>a stripped ML-DSA half re-labelled as a pure ML-DSA signature must not verify over M.</item>
    /// </list>
    /// </summary>
    public class KnownAnswerTests
    {
        #region Helper Methods (independent README reference implementation)

        // Wire-format protocol constant: intentionally keeps the original "OutSystems.PQC" identifier (frozen vectors depend on it).
        private const string LabelPrefix = "OutSystems.PQC.v1/";

        /// <summary>Per-level constants taken from the README / FIPS 203 (not from the library).</summary>
        private sealed record KemLevel(string Name, MLKemParameters Params, int EkLen, int DkLen, int CtLen, int XLen);

        private static KemLevel Kem(string name) => name switch
        {
            "MLKEM768_X25519" => new KemLevel(name, MLKemParameters.ml_kem_768, 1184, 2400, 1088, 32),
            "MLKEM1024_X448" => new KemLevel(name, MLKemParameters.ml_kem_1024, 1568, 3168, 1568, 56),
            _ => throw new ArgumentException(name),
        };

        private static byte[] Cat(params byte[][] parts)
        {
            byte[] r = new byte[parts.Sum(p => p.Length)];
            int o = 0;
            foreach (byte[] p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
            return r;
        }

        /// <summary>
        /// README "KEM combiner (exact definition)":
        /// K = HKDF-SHA256(salt = empty, IKM = ss_M || ss_X, info = label || 0x00 || ct_M || epk || PK_R, L = 32).
        /// </summary>
        private static byte[] ReadmeCombiner(KemLevel lv, byte[] secretKey, byte[] publicKey, byte[] ctM, byte[] epk)
        {
            byte[] dkRaw = secretKey[Header..(Header + lv.DkLen)];
            byte[] xSk = secretKey[(Header + lv.DkLen)..];
            Assert.Equal(lv.XLen, xSk.Length);

            // ss_M = ML-KEM.Decaps(dk, ct_M)
            var dk = MLKemPrivateKeyParameters.FromEncoding(lv.Params, dkRaw);
            var decaps = new MLKemDecapsulator(lv.Params);
            decaps.Init(dk);
            byte[] ssM = new byte[decaps.SecretLength];
            decaps.Decapsulate(ctM, 0, ctM.Length, ssM, 0, ssM.Length);

            // ss_X = X25519(sk_R, epk) | X448(sk_R, epk), and the recomputed recipient public key
            byte[] ssX;
            byte[] xPk;
            if (lv.XLen == 32)
            {
                var sk = new X25519PrivateKeyParameters(xSk);
                var agree = new X25519Agreement();
                agree.Init(sk);
                ssX = new byte[agree.AgreementSize];
                agree.CalculateAgreement(new X25519PublicKeyParameters(epk), ssX, 0);
                xPk = sk.GeneratePublicKey().GetEncoded();
            }
            else
            {
                var sk = new X448PrivateKeyParameters(xSk);
                var agree = new X448Agreement();
                agree.Init(sk);
                ssX = new byte[agree.AgreementSize];
                agree.CalculateAgreement(new X448PublicKeyParameters(epk), ssX, 0);
                xPk = sk.GeneratePublicKey().GetEncoded();
            }

            // PK_R as published (hdr | ek | pk_X) must equal what the secret key implies.
            Assert.Equal(publicKey, Cat(publicKey[..Header], dk.GetPublicKeyEncoded(), xPk));

            byte[] ikm = Cat(ssM, ssX);
            byte[] info = Cat(Encoding.ASCII.GetBytes(LabelPrefix + lv.Name), new byte[] { 0x00 }, ctM, epk, publicKey);
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, Array.Empty<byte>(), info);
        }

        /// <summary>README envelope: hdr | ct_M | epk | nonce(12) | ciphertext | tag(16), AAD = hdr || AssociatedData.</summary>
        private static byte[] ReadmeEnvelopeDecrypt(KemLevel lv, byte[] secretKey, byte[] publicKey, byte[] envelope, byte[] ad)
        {
            int o = Header;
            byte[] ctM = envelope[o..(o + lv.CtLen)]; o += lv.CtLen;
            byte[] epk = envelope[o..(o + lv.XLen)]; o += lv.XLen;
            byte[] nonce = envelope[o..(o + 12)]; o += 12;
            byte[] ciphertext = envelope[o..^16];
            byte[] tag = envelope[^16..];

            byte[] key = ReadmeCombiner(lv, secretKey, publicKey, ctM, epk);
            byte[] aad = Cat(envelope[..Header], ad);
            byte[] plaintext = new byte[ciphertext.Length];
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }

        /// <summary>README hybrid signature: M' = ASCII(label) || 0x00 || len(ctx) || ctx || M.</summary>
        private static byte[] ReadmeHybridMessage(string level, byte[] ctx, byte[] message) =>
            Cat(Encoding.ASCII.GetBytes(LabelPrefix + level), new byte[] { 0x00, (byte)ctx.Length }, ctx, message);

        /// <summary>Verifies each half of an MLDSA65_ED25519 signature directly with BouncyCastle over M'.</summary>
        private static (bool mlDsa, bool ed25519) VerifyHalvesDirectly(byte[] pk, byte[] sig, byte[] message, byte[] ctx)
        {
            const int pqPk = 1952, pqSig = 3309;
            byte[] mPrime = ReadmeHybridMessage("MLDSA65_ED25519", ctx, message);

            var ml = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
            ml.Init(false, new ParametersWithContext(MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, pk[Header..(Header + pqPk)]), ctx));
            ml.BlockUpdate(mPrime, 0, mPrime.Length);
            bool mlOk = ml.VerifySignature(sig[Header..(Header + pqSig)]);

            var ed = new Ed25519Signer();
            ed.Init(false, new Ed25519PublicKeyParameters(pk[(Header + pqPk)..]));
            ed.BlockUpdate(mPrime, 0, mPrime.Length);
            bool edOk = ed.VerifySignature(sig[(Header + pqSig)..]);

            return (mlOk, edOk);
        }

        #endregion

        #region (a) Combiner and envelope recomputed from the README spec

        [Theory]
        [InlineData("MLKEM768_X25519")]
        [InlineData("MLKEM1024_X448")]
        public void Kem_SharedSecret_MatchesIndependentReadmeCombiner(string level)
        {
            KemLevel lv = Kem(level);
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            Sut.Kem_Encapsulate(pk, out byte[] ct, out byte[] ss);

            byte[] ctM = ct[Header..(Header + lv.CtLen)];
            byte[] epk = ct[(Header + lv.CtLen)..];
            byte[] expected = ReadmeCombiner(lv, sk, pk, ctM, epk);

            Assert.Equal(expected, ss);
        }

        [Theory]
        [InlineData("MLKEM768_X25519")]
        [InlineData("MLKEM1024_X448")]
        public void Hybrid_Envelope_DecryptsWithIndependentReadmeImplementation(string level)
        {
            KemLevel lv = Kem(level);
            Sut.Kem_GenerateKeyPair(level, out byte[] pk, out byte[] sk);
            byte[] pt = Bytes("independent decrypt check");
            byte[] ad = Bytes("app:v1|tenant=t1|entity=Doc|id=7|keyId=k1");
            Sut.Hybrid_Encrypt(pk, pt, ad, out byte[] env);

            Assert.Equal(new byte[] { 0x01, pk[1], 0x04 }, env[..Header]);
            Assert.Equal(pt, ReadmeEnvelopeDecrypt(lv, sk, pk, env, ad));
        }

        [Fact]
        public void Sign_HybridHalves_VerifyIndependentlyOverReadmeMessage()
        {
            Sut.Sign_GenerateKeyPair("MLDSA65_ED25519", out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("spec check");
            Sut.Sign(sk, msg, "ctx-1", out byte[] sig);

            var (mlOk, edOk) = VerifyHalvesDirectly(pk, sig, msg, Bytes("ctx-1"));
            Assert.True(mlOk, "ML-DSA half must verify over M' with ctx as the FIPS 204 context");
            Assert.True(edOk, "Ed25519 half must verify over M'");
        }

        #endregion

        #region (b) Frozen vectors

        [Fact]
        public void Frozen_KemCiphertext_DecapsulatesToFrozenSharedSecret()
        {
            byte[] sk = FrozenVectors.Decode(FrozenVectors.KemSecretKey);
            byte[] ct = FrozenVectors.Decode(FrozenVectors.KemCiphertext);
            byte[] expected = FrozenVectors.Decode(FrozenVectors.KemSharedSecret);

            Sut.Kem_Decapsulate(sk, ct, out byte[] ss);

            Assert.Equal(expected, ss);
        }

        [Fact]
        public void Frozen_KemVector_MatchesIndependentReadmeCombiner()
        {
            KemLevel lv = Kem("MLKEM768_X25519");
            byte[] pk = FrozenVectors.Decode(FrozenVectors.KemPublicKey);
            byte[] sk = FrozenVectors.Decode(FrozenVectors.KemSecretKey);
            byte[] ct = FrozenVectors.Decode(FrozenVectors.KemCiphertext);

            byte[] k = ReadmeCombiner(lv, sk, pk, ct[Header..(Header + lv.CtLen)], ct[(Header + lv.CtLen)..]);

            Assert.Equal(FrozenVectors.Decode(FrozenVectors.KemSharedSecret), k);
        }

        [Fact]
        public void Frozen_Envelope_StillDecrypts()
        {
            byte[] pk = FrozenVectors.Decode(FrozenVectors.KemPublicKey);
            byte[] sk = FrozenVectors.Decode(FrozenVectors.KemSecretKey);
            byte[] env = FrozenVectors.Decode(FrozenVectors.Envelope);
            byte[] ad = Bytes(FrozenVectors.EnvelopeAssociatedData);
            byte[] expected = Bytes(FrozenVectors.EnvelopePlaintext);

            Assert.Equal(new byte[] { 0x01, 0x01, 0x01 }, pk[..Header]);
            Assert.Equal(new byte[] { 0x01, 0x01, 0x02 }, sk[..Header]);
            Assert.Equal(new byte[] { 0x01, 0x01, 0x04 }, env[..Header]);

            Sut.Hybrid_Decrypt(sk, env, ad, out byte[] pt);
            Assert.Equal(expected, pt);
            Assert.Equal(expected, ReadmeEnvelopeDecrypt(Kem("MLKEM768_X25519"), sk, pk, env, ad));

            // The AssociatedData is not stored in the envelope: it must be rebuilt byte for byte.
            Assert.Throws<CryptographicException>(() =>
                Sut.Hybrid_Decrypt(sk, env, Bytes(FrozenVectors.EnvelopeAssociatedData + " "), out _));
        }

        [Fact]
        public void Frozen_HybridSignature_StillVerifies()
        {
            byte[] pk = FrozenVectors.Decode(FrozenVectors.SignPublicKey);
            byte[] sig = FrozenVectors.Decode(FrozenVectors.SignSignature);
            byte[] msg = Bytes(FrozenVectors.SignedMessage);

            Assert.Equal(new byte[] { 0x01, 0x11, 0x05 }, sig[..Header]);
            Assert.Equal(Header + 3309 + 64, sig.Length);

            Sut.Verify(pk, msg, sig, FrozenVectors.SignContext, out bool valid);
            Assert.True(valid);

            var (mlOk, edOk) = VerifyHalvesDirectly(pk, sig, msg, Bytes(FrozenVectors.SignContext));
            Assert.True(mlOk && edOk);

            Sut.Verify(pk, msg, sig, "other-context", out bool wrongCtx);
            Assert.False(wrongCtx);
        }

        [Fact]
        public void Frozen_SlhDsaSignature_StillVerifies_AndIsPlainFips205()
        {
            byte[] pk = FrozenVectors.Decode(FrozenVectors.SlhPublicKey);
            byte[] sig = FrozenVectors.Decode(FrozenVectors.SlhSignature);
            byte[] msg = Bytes(FrozenVectors.SignedMessage);
            byte[] ctx = Bytes(FrozenVectors.SignContext);

            Assert.Equal(new byte[] { 0x01, 0x21, 0x05 }, sig[..Header]);

            Sut.SlhDsa_Verify(pk, msg, sig, FrozenVectors.SignContext, out bool valid);
            Assert.True(valid);

            // The body is a standard FIPS 205 signature over M with ctx (no library-specific wrapping).
            var v = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: false);
            v.Init(false, new ParametersWithContext(SlhDsaPublicKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, pk[Header..]), ctx));
            v.BlockUpdate(msg, 0, msg.Length);
            Assert.True(v.VerifySignature(sig[Header..]));
        }

        #endregion

        #region (c) Stripped-half negative test

        [Fact]
        public void Verify_MlDsaHalfStrippedAndRelabelledAsPure_DoesNotVerifyOverM()
        {
            Sut.Sign_GenerateKeyPair("MLDSA65_ED25519", out byte[] pk, out byte[] sk);
            byte[] msg = Bytes("pay 100 to alice");
            const string ctx = "invoice-v1";
            Sut.Sign(sk, msg, ctx, out byte[] hybridSig);

            // Re-wrap the ML-DSA-65 half and key as a pure MLDSA65 (algorithm id 0x13) signature and key.
            byte[] purePk = Cat(new byte[] { 0x01, 0x13, 0x01 }, pk[Header..(Header + 1952)]);
            byte[] pureSig = Cat(new byte[] { 0x01, 0x13, 0x05 }, hybridSig[Header..(Header + 3309)]);

            Sut.Verify(purePk, msg, pureSig, ctx, out bool overM);
            Assert.False(overM);
            Sut.Verify(purePk, msg, pureSig, string.Empty, out bool overMNoCtx);
            Assert.False(overMNoCtx);

            // The Ed25519 half alone does not verify over M either.
            var ed = new Ed25519Signer();
            ed.Init(false, new Ed25519PublicKeyParameters(pk[(Header + 1952)..]));
            ed.BlockUpdate(msg, 0, msg.Length);
            Assert.False(ed.VerifySignature(hybridSig[(Header + 3309)..]));

            // Sanity: the halves are genuine (they verify over the label-prefixed M').
            var (mlOk, edOk) = VerifyHalvesDirectly(pk, hybridSig, msg, Bytes(ctx));
            Assert.True(mlOk && edOk);
        }

        #endregion
    }
}
