using System;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>
    /// ML-DSA (FIPS 204) signatures, optionally hybrid with Ed25519 / Ed448.
    /// <code>
    /// PublicKey = hdr(PK)  | ML-DSA pk  | Ed pk   (Ed part only for hybrid levels)
    /// SecretKey = hdr(SK)  | ML-DSA sk  | Ed sk
    /// Signature = hdr(SIG) | ML-DSA sig | Ed sig
    ///
    /// Pure levels  : ML-DSA.Sign(sk, M, ctx)                       (plain FIPS 204)
    /// Hybrid levels: M' = label | 0x00 | len(ctx) | ctx | M
    ///                ML-DSA.Sign(sk, M', ctx) and EdDSA.Sign(sk, M') (both must verify)
    /// </code>
    /// </summary>
    internal static class HybridSigner
    {
        public static void GenerateKeyPair(AlgorithmSpec spec, out byte[] publicKey, out byte[] secretKey)
        {
            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(Rng.Instance, spec.MlDsa!));
            AsymmetricCipherKeyPair kp = generator.GenerateKeyPair();
            byte[] pqPk = ((MLDsaPublicKeyParameters)kp.Public).GetEncoded();
            byte[] pqSk = ((MLDsaPrivateKeyParameters)kp.Private).GetEncoded();

            byte[] edPk = Array.Empty<byte>();
            byte[] edSk = Array.Empty<byte>();
            try
            {
                if (spec.Classical == Classical.Ed25519)
                {
                    var sk = new Ed25519PrivateKeyParameters(Rng.Instance);
                    edSk = sk.GetEncoded();
                    edPk = sk.GeneratePublicKey().GetEncoded();
                }
                else if (spec.Classical == Classical.Ed448)
                {
                    var sk = new Ed448PrivateKeyParameters(Rng.Instance);
                    edSk = sk.GetEncoded();
                    edPk = sk.GeneratePublicKey().GetEncoded();
                }

                publicKey = Pack(spec, ObjectType.PublicKey, pqPk, edPk);
                secretKey = Pack(spec, ObjectType.SecretKey, pqSk, edSk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pqSk);
                CryptographicOperations.ZeroMemory(edSk);
            }
        }

        public static byte[] Sign(AlgorithmSpec spec, byte[] secretKey, byte[] message, byte[] context)
        {
            int h = Format.HeaderLength;
            byte[] pqSkBytes = secretKey.AsSpan(h, spec.PqSecretKeyLength).ToArray();
            MLDsaPrivateKeyParameters pqSk;
            try
            {
                pqSk = MLDsaPrivateKeyParameters.FromEncoding(spec.MlDsa!, pqSkBytes);
            }
            catch (Exception)
            {
                throw new ArgumentException("SecretKey is malformed or corrupted.", "SecretKey");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pqSkBytes);
            }

            byte[] toSign = spec.Classical == Classical.None ? message : BuildHybridMessage(spec, message, context);

            byte[] signature = new byte[spec.SignatureLength];
            Format.WriteHeader(signature, spec, ObjectType.Signature);

            var mlDsa = new MLDsaSigner(spec.MlDsa!, deterministic: false);
            mlDsa.Init(true, new ParametersWithContext(new ParametersWithRandom(pqSk, Rng.Instance), context));
            mlDsa.BlockUpdate(toSign, 0, toSign.Length);
            byte[] pqSig = mlDsa.GenerateSignature();
            Buffer.BlockCopy(pqSig, 0, signature, h, pqSig.Length);

            if (spec.Classical != Classical.None)
            {
                byte[] edSkBytes = secretKey.AsSpan(h + spec.PqSecretKeyLength, spec.ClassicalSecretKeyLength).ToArray();
                try
                {
                    ISigner ed = spec.Classical == Classical.Ed25519 ? new Ed25519Signer() : new Ed448Signer(Array.Empty<byte>());
                    ICipherParameters edKey = spec.Classical == Classical.Ed25519
                        ? new Ed25519PrivateKeyParameters(edSkBytes)
                        : new Ed448PrivateKeyParameters(edSkBytes);
                    ed.Init(true, edKey);
                    ed.BlockUpdate(toSign, 0, toSign.Length);
                    byte[] edSig = ed.GenerateSignature();
                    Buffer.BlockCopy(edSig, 0, signature, h + spec.PqOutputLength, edSig.Length);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(edSkBytes);
                }
            }

            return signature;
        }

        public static bool Verify(AlgorithmSpec spec, byte[] publicKey, byte[] message, byte[] signature, byte[] context)
        {
            int h = Format.HeaderLength;
            MLDsaPublicKeyParameters pqPk;
            try
            {
                pqPk = MLDsaPublicKeyParameters.FromEncoding(spec.MlDsa!, publicKey.AsSpan(h, spec.PqPublicKeyLength).ToArray());
            }
            catch (Exception)
            {
                throw new ArgumentException("PublicKey is malformed.", "PublicKey");
            }

            byte[] toVerify = spec.Classical == Classical.None ? message : BuildHybridMessage(spec, message, context);

            var mlDsa = new MLDsaSigner(spec.MlDsa!, deterministic: false);
            mlDsa.Init(false, new ParametersWithContext(pqPk, context));
            mlDsa.BlockUpdate(toVerify, 0, toVerify.Length);
            bool pqValid = SafeVerify(mlDsa, signature.AsSpan(h, spec.PqOutputLength).ToArray());

            bool classicalValid = true;
            if (spec.Classical != Classical.None)
            {
                ReadOnlySpan<byte> edPkBytes = publicKey.AsSpan(h + spec.PqPublicKeyLength, spec.ClassicalPublicKeyLength);
                ISigner ed;
                try
                {
                    ed = spec.Classical == Classical.Ed25519 ? new Ed25519Signer() : new Ed448Signer(Array.Empty<byte>());
                    ICipherParameters edKey = spec.Classical == Classical.Ed25519
                        ? new Ed25519PublicKeyParameters(edPkBytes)
                        : new Ed448PublicKeyParameters(edPkBytes);
                    ed.Init(false, edKey);
                }
                catch (Exception)
                {
                    throw new ArgumentException("PublicKey is malformed: the EdDSA public key is invalid.", "PublicKey");
                }
                ed.BlockUpdate(toVerify, 0, toVerify.Length);
                classicalValid = SafeVerify(ed, signature.AsSpan(h + spec.PqOutputLength, spec.ClassicalSignatureLength).ToArray());
            }

            // Evaluate both halves before combining (no short-circuit): valid only if BOTH verify.
            return pqValid & classicalValid;
        }

        /// <summary>M' = label | 0x00 | len(ctx) | ctx | M — binds the level and context into both halves.</summary>
        internal static byte[] BuildHybridMessage(AlgorithmSpec spec, byte[] message, byte[] context)
        {
            byte[] label = Encoding.ASCII.GetBytes(spec.Label);
            byte[] result = new byte[label.Length + 2 + context.Length + message.Length];
            int o = 0;
            Buffer.BlockCopy(label, 0, result, o, label.Length); o += label.Length;
            result[o++] = 0x00;
            result[o++] = (byte)context.Length;
            Buffer.BlockCopy(context, 0, result, o, context.Length); o += context.Length;
            Buffer.BlockCopy(message, 0, result, o, message.Length);
            return result;
        }

        private static bool SafeVerify(ISigner signer, byte[] signature)
        {
            try
            {
                return signer.VerifySignature(signature);
            }
            catch (Exception)
            {
                // A structurally broken signature body is simply an invalid signature.
                return false;
            }
        }

        private static byte[] Pack(AlgorithmSpec spec, ObjectType type, byte[] pq, byte[] classical)
        {
            byte[] result = new byte[Format.HeaderLength + pq.Length + classical.Length];
            Format.WriteHeader(result, spec, type);
            Buffer.BlockCopy(pq, 0, result, Format.HeaderLength, pq.Length);
            Buffer.BlockCopy(classical, 0, result, Format.HeaderLength + pq.Length, classical.Length);
            return result;
        }
    }
}
