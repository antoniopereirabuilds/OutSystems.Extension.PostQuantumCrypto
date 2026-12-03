using System;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>
    /// Hybrid KEM: ML-KEM (FIPS 203) + X25519/X448, combined with HKDF-SHA256.
    /// <code>
    /// PublicKey  = hdr(PK) | ML-KEM ek | ECDH pk
    /// SecretKey  = hdr(SK) | ML-KEM dk | ECDH sk
    /// Ciphertext = hdr(CT) | ML-KEM ct | ECDH ephemeral pk
    /// K = HKDF-SHA256(salt = "", IKM = ss_MLKEM | ss_ECDH,
    ///                 info = label | 0x00 | ct_MLKEM | epk_ECDH | PublicKey, L = 32)
    /// </code>
    /// </summary>
    internal static class HybridKem
    {
        internal readonly struct EncapsulationResult
        {
            public EncapsulationResult(byte[] ciphertextBody, byte[] sharedSecret)
            {
                CiphertextBody = ciphertextBody;
                SharedSecret = sharedSecret;
            }

            /// <summary>ML-KEM ct | ECDH ephemeral public key (no header).</summary>
            public byte[] CiphertextBody { get; }
            public byte[] SharedSecret { get; }
        }

        public static void GenerateKeyPair(AlgorithmSpec spec, out byte[] publicKey, out byte[] secretKey)
        {
            var generator = new MLKemKeyPairGenerator();
            generator.Init(new MLKemKeyGenerationParameters(Rng.Instance, spec.MlKem!));
            AsymmetricCipherKeyPair kp = generator.GenerateKeyPair();
            byte[] ek = ((MLKemPublicKeyParameters)kp.Public).GetEncoded();
            byte[] dk = ((MLKemPrivateKeyParameters)kp.Private).GetEncoded();
            byte[] ecdhSk = Array.Empty<byte>();

            try
            {
                byte[] ecdhPk;
                if (spec.Classical == Classical.X25519)
                {
                    var sk = new X25519PrivateKeyParameters(Rng.Instance);
                    ecdhSk = sk.GetEncoded();
                    ecdhPk = sk.GeneratePublicKey().GetEncoded();
                }
                else
                {
                    var sk = new X448PrivateKeyParameters(Rng.Instance);
                    ecdhSk = sk.GetEncoded();
                    ecdhPk = sk.GeneratePublicKey().GetEncoded();
                }

                publicKey = Concat(spec, ObjectType.PublicKey, ek, ecdhPk);
                secretKey = Concat(spec, ObjectType.SecretKey, dk, ecdhSk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dk);
                CryptographicOperations.ZeroMemory(ecdhSk);
            }
        }

        /// <summary>Encapsulates to a parsed, length-validated public key.</summary>
        public static EncapsulationResult Encapsulate(AlgorithmSpec spec, byte[] publicKey)
        {
            int ekLen = spec.PqPublicKeyLength;
            int h = Format.HeaderLength;

            MLKemPublicKeyParameters ek;
            try
            {
                ek = MLKemPublicKeyParameters.FromEncoding(spec.MlKem!, publicKey.AsSpan(h, ekLen).ToArray());
            }
            catch (Exception)
            {
                throw new ArgumentException("PublicKey is malformed: the ML-KEM encapsulation key is invalid.", "PublicKey");
            }

            var encapsulator = new MLKemEncapsulator(spec.MlKem!);
            encapsulator.Init(new ParametersWithRandom(ek, Rng.Instance));
            byte[] ctBody = new byte[spec.KemCiphertextBodyLength];
            byte[] ssM = new byte[encapsulator.SecretLength];
            byte[] ssX = Array.Empty<byte>();
            try
            {
                try
                {
                    encapsulator.Encapsulate(ctBody, 0, spec.PqOutputLength, ssM, 0, ssM.Length);
                }
                catch (Exception)
                {
                    throw new ArgumentException("PublicKey is malformed: ML-KEM encapsulation failed.", "PublicKey");
                }

                ReadOnlySpan<byte> recipientEcdh = publicKey.AsSpan(h + ekLen, spec.ClassicalPublicKeyLength);
                try
                {
                    if (spec.Classical == Classical.X25519)
                    {
                        var eph = new X25519PrivateKeyParameters(Rng.Instance);
                        eph.GeneratePublicKey().Encode(ctBody, spec.PqOutputLength);
                        ssX = new byte[X25519PrivateKeyParameters.SecretSize];
                        eph.GenerateSecret(new X25519PublicKeyParameters(recipientEcdh), ssX, 0);
                    }
                    else
                    {
                        var eph = new X448PrivateKeyParameters(Rng.Instance);
                        eph.GeneratePublicKey().Encode(ctBody, spec.PqOutputLength);
                        ssX = new byte[X448PrivateKeyParameters.SecretSize];
                        eph.GenerateSecret(new X448PublicKeyParameters(recipientEcdh), ssX, 0);
                    }
                }
                catch (Exception)
                {
                    throw new ArgumentException("PublicKey is malformed: the ECDH public key is invalid.", "PublicKey");
                }

                byte[] key = Combine(spec, ssM, ssX, ctBody, publicKey);
                return new EncapsulationResult(ctBody, key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ssM);
                CryptographicOperations.ZeroMemory(ssX);
            }
        }

        /// <summary>
        /// Decapsulates a ciphertext body (ML-KEM ct | ECDH ephemeral pk) with a parsed secret key.
        /// A wrong key or a modified ML-KEM ciphertext yields a different secret (implicit rejection).
        /// Throws <see cref="ArgumentException"/> for a corrupted secret key (ParamName "SecretKey") or an
        /// ECDH ephemeral public key that is rejected by X25519/X448 because it is low-order (ParamName "Ciphertext").
        /// </summary>
        public static byte[] Decapsulate(AlgorithmSpec spec, byte[] secretKey, ReadOnlySpan<byte> ctBody)
        {
            int h = Format.HeaderLength;
            byte[] dkBytes = secretKey.AsSpan(h, spec.PqSecretKeyLength).ToArray();
            byte[] ecdhSkBytes = secretKey.AsSpan(h + spec.PqSecretKeyLength, spec.ClassicalSecretKeyLength).ToArray();
            byte[] ssX = Array.Empty<byte>();
            byte[] ssM = Array.Empty<byte>();

            try
            {
                MLKemPrivateKeyParameters dk;
                try
                {
                    dk = MLKemPrivateKeyParameters.FromEncoding(spec.MlKem!, dkBytes);
                }
                catch (Exception)
                {
                    throw new ArgumentException("SecretKey is malformed or corrupted.", "SecretKey");
                }

                // Re-create the recipient public key exactly as published (header | ek | ECDH pk).
                byte[] ecdhPk;
                ReadOnlySpan<byte> ephPk = ctBody.Slice(spec.PqOutputLength, spec.ClassicalPublicKeyLength);
                try
                {
                    if (spec.Classical == Classical.X25519)
                    {
                        var sk = new X25519PrivateKeyParameters(ecdhSkBytes);
                        ecdhPk = sk.GeneratePublicKey().GetEncoded();
                        ssX = new byte[X25519PrivateKeyParameters.SecretSize];
                        sk.GenerateSecret(new X25519PublicKeyParameters(ephPk), ssX, 0);
                    }
                    else
                    {
                        var sk = new X448PrivateKeyParameters(ecdhSkBytes);
                        ecdhPk = sk.GeneratePublicKey().GetEncoded();
                        ssX = new byte[X448PrivateKeyParameters.SecretSize];
                        sk.GenerateSecret(new X448PublicKeyParameters(ephPk), ssX, 0);
                    }
                }
                catch (Exception)
                {
                    throw new ArgumentException("Ciphertext is malformed: the ECDH ephemeral public key is invalid (low-order point).", "Ciphertext");
                }

                byte[] recipientPk = Concat(spec, ObjectType.PublicKey, dk.GetPublicKeyEncoded(), ecdhPk);

                var decapsulator = new MLKemDecapsulator(spec.MlKem!);
                decapsulator.Init(dk);
                ssM = new byte[decapsulator.SecretLength];
                decapsulator.Decapsulate(ctBody.Slice(0, spec.PqOutputLength), ssM);

                return Combine(spec, ssM, ssX, ctBody, recipientPk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dkBytes);
                CryptographicOperations.ZeroMemory(ecdhSkBytes);
                CryptographicOperations.ZeroMemory(ssX);
                CryptographicOperations.ZeroMemory(ssM);
            }
        }

        /// <summary>
        /// HKDF-SHA256 combiner. Secrets go into IKM; the public transcript (label, ML-KEM ciphertext,
        /// ECDH ephemeral key, full recipient public key incl. header) goes into info. All transcript
        /// fields have fixed lengths per level, so the concatenation is unambiguous.
        /// </summary>
        internal static byte[] Combine(AlgorithmSpec spec, ReadOnlySpan<byte> ssMlKem, ReadOnlySpan<byte> ssEcdh,
            ReadOnlySpan<byte> ctBody, ReadOnlySpan<byte> recipientPublicKey)
        {
            byte[] label = Encoding.ASCII.GetBytes(spec.Label);

            byte[] info = new byte[label.Length + 1 + ctBody.Length + recipientPublicKey.Length];
            int o = 0;
            label.CopyTo(info, o); o += label.Length;
            info[o++] = 0x00;
            ctBody.CopyTo(info.AsSpan(o)); o += ctBody.Length;
            recipientPublicKey.CopyTo(info.AsSpan(o));

            byte[] ikm = new byte[ssMlKem.Length + ssEcdh.Length];
            try
            {
                ssMlKem.CopyTo(ikm);
                ssEcdh.CopyTo(ikm.AsSpan(ssMlKem.Length));

                var hkdf = new HkdfBytesGenerator(new Sha256Digest());
                hkdf.Init(new HkdfParameters(ikm, null, info));
                byte[] key = new byte[Format.SharedSecretLength];
                hkdf.GenerateBytes(key, 0, key.Length);
                return key;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ikm);
            }
        }

        private static byte[] Concat(AlgorithmSpec spec, ObjectType type, byte[] pq, byte[] classical)
        {
            byte[] result = new byte[Format.HeaderLength + pq.Length + classical.Length];
            Format.WriteHeader(result, spec, type);
            Buffer.BlockCopy(pq, 0, result, Format.HeaderLength, pq.Length);
            Buffer.BlockCopy(classical, 0, result, Format.HeaderLength + pq.Length, classical.Length);
            return result;
        }
    }
}
