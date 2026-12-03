using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>
    /// SLH-DSA (FIPS 205), pure mode with optional context, hedged (randomized) signing.
    /// <code>
    /// PublicKey = hdr(PK) | pk ; SecretKey = hdr(SK) | sk ; Signature = hdr(SIG) | sig
    /// </code>
    /// </summary>
    internal static class SlhDsaEngine
    {
        public static void GenerateKeyPair(AlgorithmSpec spec, out byte[] publicKey, out byte[] secretKey)
        {
            var generator = new SlhDsaKeyPairGenerator();
            generator.Init(new SlhDsaKeyGenerationParameters(Rng.Instance, spec.SlhDsa!));
            AsymmetricCipherKeyPair kp = generator.GenerateKeyPair();
            byte[] pk = ((SlhDsaPublicKeyParameters)kp.Public).GetEncoded();
            byte[] sk = ((SlhDsaPrivateKeyParameters)kp.Private).GetEncoded();

            try
            {
                publicKey = WithHeader(spec, ObjectType.PublicKey, pk);
                secretKey = WithHeader(spec, ObjectType.SecretKey, sk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sk);
            }
        }

        public static byte[] Sign(AlgorithmSpec spec, byte[] secretKey, byte[] message, byte[] context)
        {
            byte[] skBytes = secretKey.AsSpan(Format.HeaderLength, spec.PqSecretKeyLength).ToArray();
            SlhDsaPrivateKeyParameters sk;
            try
            {
                sk = SlhDsaPrivateKeyParameters.FromEncoding(spec.SlhDsa!, skBytes);
            }
            catch (Exception)
            {
                throw new ArgumentException("SecretKey is malformed or corrupted.", "SecretKey");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(skBytes);
            }

            var signer = new SlhDsaSigner(spec.SlhDsa!, deterministic: false);
            signer.Init(true, new ParametersWithContext(new ParametersWithRandom(sk, Rng.Instance), context));
            signer.BlockUpdate(message, 0, message.Length);
            return WithHeader(spec, ObjectType.Signature, signer.GenerateSignature());
        }

        public static bool Verify(AlgorithmSpec spec, byte[] publicKey, byte[] message, byte[] signature, byte[] context)
        {
            SlhDsaPublicKeyParameters pk;
            try
            {
                pk = SlhDsaPublicKeyParameters.FromEncoding(spec.SlhDsa!, publicKey.AsSpan(Format.HeaderLength).ToArray());
            }
            catch (Exception)
            {
                throw new ArgumentException("PublicKey is malformed.", "PublicKey");
            }

            var verifier = new SlhDsaSigner(spec.SlhDsa!, deterministic: false);
            verifier.Init(false, new ParametersWithContext(pk, context));
            verifier.BlockUpdate(message, 0, message.Length);
            try
            {
                return verifier.VerifySignature(signature.AsSpan(Format.HeaderLength).ToArray());
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static byte[] WithHeader(AlgorithmSpec spec, ObjectType type, byte[] body)
        {
            byte[] result = new byte[Format.HeaderLength + body.Length];
            Format.WriteHeader(result, spec, type);
            Buffer.BlockCopy(body, 0, result, Format.HeaderLength, body.Length);
            return result;
        }
    }
}
