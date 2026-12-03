using System;
using System.Collections.Generic;
using System.Linq;
using Org.BouncyCastle.Crypto.Parameters;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>Kind of object carried in a self-describing blob (third header byte).</summary>
    internal enum ObjectType : byte
    {
        PublicKey = 0x01,
        SecretKey = 0x02,
        KemCiphertext = 0x03,
        Envelope = 0x04,
        Signature = 0x05,
    }

    /// <summary>Algorithm family, used to reject keys passed to the wrong group of actions.</summary>
    internal enum AlgorithmFamily
    {
        Kem,
        MlDsa,
        SlhDsa,
    }

    /// <summary>Classical half of a hybrid algorithm.</summary>
    internal enum Classical
    {
        None,
        X25519,
        X448,
        Ed25519,
        Ed448,
    }

    /// <summary>Algorithm identifiers (second header byte). Values are part of the wire format: never renumber.</summary>
    internal enum AlgorithmId : byte
    {
        MlKem768X25519 = 0x01,
        MlKem1024X448 = 0x02,

        MlDsa65Ed25519 = 0x11,
        MlDsa87Ed448 = 0x12,
        MlDsa65 = 0x13,
        MlDsa87 = 0x14,

        SlhDsaSha2_128s = 0x21,
        SlhDsaSha2_128f = 0x22,
        SlhDsaSha2_192s = 0x23,
        SlhDsaSha2_256s = 0x24,
        SlhDsaShake_128s = 0x25,
        SlhDsaShake_256f = 0x26,
    }

    /// <summary>Static description of one supported algorithm (sizes are FIPS 203/204/205 values).</summary>
    internal sealed class AlgorithmSpec
    {
        public required AlgorithmId Id { get; init; }
        public required string Name { get; init; }
        public required AlgorithmFamily Family { get; init; }
        public Classical Classical { get; init; } = Classical.None;

        public MLKemParameters? MlKem { get; init; }
        public MLDsaParameters? MlDsa { get; init; }
        public SlhDsaParameters? SlhDsa { get; init; }

        /// <summary>Raw PQ public key length (ML-KEM ek / ML-DSA pk / SLH-DSA pk).</summary>
        public required int PqPublicKeyLength { get; init; }
        /// <summary>Raw PQ secret key length (ML-KEM dk / ML-DSA sk / SLH-DSA sk).</summary>
        public required int PqSecretKeyLength { get; init; }
        /// <summary>Raw PQ ciphertext length (ML-KEM) or signature length (ML-DSA / SLH-DSA).</summary>
        public required int PqOutputLength { get; init; }

        /// <summary>Classical public key length (0 when pure PQ).</summary>
        public int ClassicalPublicKeyLength { get; init; }
        /// <summary>Classical secret key length (0 when pure PQ).</summary>
        public int ClassicalSecretKeyLength { get; init; }
        /// <summary>Classical signature length (EdDSA only).</summary>
        public int ClassicalSignatureLength { get; init; }

        /// <summary>Domain-separation label bound into the KEM combiner / hybrid signature message.</summary>
        public string Label => Format.LabelPrefix + Name;

        public int PublicKeyLength => Format.HeaderLength + PqPublicKeyLength + ClassicalPublicKeyLength;
        public int SecretKeyLength => Format.HeaderLength + PqSecretKeyLength + ClassicalSecretKeyLength;

        /// <summary>KEM ciphertext = header | ML-KEM ct | ECDH ephemeral public key.</summary>
        public int KemCiphertextBodyLength => PqOutputLength + ClassicalPublicKeyLength;
        public int KemCiphertextLength => Format.HeaderLength + KemCiphertextBodyLength;

        /// <summary>Signature = header | PQ signature | classical signature.</summary>
        public int SignatureLength => Format.HeaderLength + PqOutputLength + ClassicalSignatureLength;

        /// <summary>Minimum envelope length (empty plaintext).</summary>
        public int MinEnvelopeLength => Format.HeaderLength + KemCiphertextBodyLength + Format.NonceLength + Format.TagLength;
    }

    /// <summary>
    /// Self-describing binary format: <c>[version][algorithm id][object type] || body</c>.
    /// </summary>
    internal static class Format
    {
        public const byte Version = 0x01;
        public const int HeaderLength = 3;
        public const int NonceLength = 12;
        public const int TagLength = 16;
        public const int SharedSecretLength = 32;
        public const int MaxContextLength = 255;
        // Wire-format protocol constant: intentionally keeps the original "OutSystems.PQC" identifier after the rename (do not change).
        public const string LabelPrefix = "OutSystems.PQC.v1/";

        public const string DefaultKemLevel = "MLKEM768_X25519";
        public const string DefaultSignLevel = "MLDSA65_ED25519";
        public const string DefaultSlhDsaVariant = "SHA2_128s";

        private static readonly AlgorithmSpec[] All =
        {
            new() { Id = AlgorithmId.MlKem768X25519, Name = "MLKEM768_X25519", Family = AlgorithmFamily.Kem, Classical = Classical.X25519,
                    MlKem = MLKemParameters.ml_kem_768, PqPublicKeyLength = 1184, PqSecretKeyLength = 2400, PqOutputLength = 1088,
                    ClassicalPublicKeyLength = 32, ClassicalSecretKeyLength = 32 },
            new() { Id = AlgorithmId.MlKem1024X448, Name = "MLKEM1024_X448", Family = AlgorithmFamily.Kem, Classical = Classical.X448,
                    MlKem = MLKemParameters.ml_kem_1024, PqPublicKeyLength = 1568, PqSecretKeyLength = 3168, PqOutputLength = 1568,
                    ClassicalPublicKeyLength = 56, ClassicalSecretKeyLength = 56 },

            new() { Id = AlgorithmId.MlDsa65Ed25519, Name = "MLDSA65_ED25519", Family = AlgorithmFamily.MlDsa, Classical = Classical.Ed25519,
                    MlDsa = MLDsaParameters.ml_dsa_65, PqPublicKeyLength = 1952, PqSecretKeyLength = 4032, PqOutputLength = 3309,
                    ClassicalPublicKeyLength = 32, ClassicalSecretKeyLength = 32, ClassicalSignatureLength = 64 },
            new() { Id = AlgorithmId.MlDsa87Ed448, Name = "MLDSA87_ED448", Family = AlgorithmFamily.MlDsa, Classical = Classical.Ed448,
                    MlDsa = MLDsaParameters.ml_dsa_87, PqPublicKeyLength = 2592, PqSecretKeyLength = 4896, PqOutputLength = 4627,
                    ClassicalPublicKeyLength = 57, ClassicalSecretKeyLength = 57, ClassicalSignatureLength = 114 },
            new() { Id = AlgorithmId.MlDsa65, Name = "MLDSA65", Family = AlgorithmFamily.MlDsa,
                    MlDsa = MLDsaParameters.ml_dsa_65, PqPublicKeyLength = 1952, PqSecretKeyLength = 4032, PqOutputLength = 3309 },
            new() { Id = AlgorithmId.MlDsa87, Name = "MLDSA87", Family = AlgorithmFamily.MlDsa,
                    MlDsa = MLDsaParameters.ml_dsa_87, PqPublicKeyLength = 2592, PqSecretKeyLength = 4896, PqOutputLength = 4627 },

            new() { Id = AlgorithmId.SlhDsaSha2_128s, Name = "SHA2_128s", Family = AlgorithmFamily.SlhDsa,
                    SlhDsa = SlhDsaParameters.slh_dsa_sha2_128s, PqPublicKeyLength = 32, PqSecretKeyLength = 64, PqOutputLength = 7856 },
            new() { Id = AlgorithmId.SlhDsaSha2_128f, Name = "SHA2_128f", Family = AlgorithmFamily.SlhDsa,
                    SlhDsa = SlhDsaParameters.slh_dsa_sha2_128f, PqPublicKeyLength = 32, PqSecretKeyLength = 64, PqOutputLength = 17088 },
            new() { Id = AlgorithmId.SlhDsaSha2_192s, Name = "SHA2_192s", Family = AlgorithmFamily.SlhDsa,
                    SlhDsa = SlhDsaParameters.slh_dsa_sha2_192s, PqPublicKeyLength = 48, PqSecretKeyLength = 96, PqOutputLength = 16224 },
            new() { Id = AlgorithmId.SlhDsaSha2_256s, Name = "SHA2_256s", Family = AlgorithmFamily.SlhDsa,
                    SlhDsa = SlhDsaParameters.slh_dsa_sha2_256s, PqPublicKeyLength = 64, PqSecretKeyLength = 128, PqOutputLength = 29792 },
            new() { Id = AlgorithmId.SlhDsaShake_128s, Name = "SHAKE_128s", Family = AlgorithmFamily.SlhDsa,
                    SlhDsa = SlhDsaParameters.slh_dsa_shake_128s, PqPublicKeyLength = 32, PqSecretKeyLength = 64, PqOutputLength = 7856 },
            new() { Id = AlgorithmId.SlhDsaShake_256f, Name = "SHAKE_256f", Family = AlgorithmFamily.SlhDsa,
                    SlhDsa = SlhDsaParameters.slh_dsa_shake_256f, PqPublicKeyLength = 64, PqSecretKeyLength = 128, PqOutputLength = 49856 },
        };

        private static readonly Dictionary<AlgorithmId, AlgorithmSpec> ById = All.ToDictionary(a => a.Id);

        public static IEnumerable<AlgorithmSpec> Family(AlgorithmFamily family) => All.Where(a => a.Family == family);

        /// <summary>Resolves a level/variant name (case-insensitive, empty = default) within a family.</summary>
        public static AlgorithmSpec Resolve(AlgorithmFamily family, string? name, string paramName)
        {
            string defaultName = family switch
            {
                AlgorithmFamily.Kem => DefaultKemLevel,
                AlgorithmFamily.MlDsa => DefaultSignLevel,
                _ => DefaultSlhDsaVariant,
            };
            string requested = string.IsNullOrWhiteSpace(name) ? defaultName : name.Trim();

            foreach (var spec in Family(family))
            {
                if (string.Equals(spec.Name, requested, StringComparison.OrdinalIgnoreCase))
                {
                    return spec;
                }
            }

            // The caller's text is deliberately not echoed (log-forging / reflection hygiene): list the valid values instead.
            string valid = string.Join(", ", Family(family).Select(a => a.Name));
            throw new ArgumentException($"Unsupported {paramName}. Valid values: {valid} (case-insensitive; empty selects {defaultName}).", paramName);
        }

        public static AlgorithmSpec Get(AlgorithmId id) => ById[id];

        /// <summary>Writes the 3-byte header at the start of <paramref name="buffer"/>.</summary>
        public static void WriteHeader(byte[] buffer, AlgorithmSpec spec, ObjectType type)
        {
            buffer[0] = Version;
            buffer[1] = (byte)spec.Id;
            buffer[2] = (byte)type;
        }

        /// <summary>
        /// Validates the header and exact length of a self-describing blob and returns its algorithm.
        /// Error messages describe the blob's kind only, never its content: header byte values are not echoed,
        /// because a secret key passed in the wrong parameter would otherwise leak bytes into logs.
        /// </summary>
        public static AlgorithmSpec Parse(byte[]? data, string paramName, AlgorithmFamily family, ObjectType type)
        {
            ArgumentNullException.ThrowIfNull(data, paramName);
            string expected = Describe(family, type);

            if (data.Length == 0)
            {
                throw new ArgumentException($"{paramName} is empty; expected {expected}.", paramName);
            }
            if (data.Length < HeaderLength)
            {
                throw new ArgumentException($"{paramName} is too short to be a PQC object; expected {expected}.", paramName);
            }
            if (data[0] != Version)
            {
                throw new ArgumentException($"{paramName} is not a PQC object or uses an unsupported format version; expected {expected}.", paramName);
            }
            if (!Enum.IsDefined(typeof(AlgorithmId), data[1]))
            {
                throw new ArgumentException($"{paramName} uses an unknown algorithm id; expected {expected}.", paramName);
            }
            if (!Enum.IsDefined(typeof(ObjectType), data[2]))
            {
                throw new ArgumentException($"{paramName} has an unknown object type; expected {expected}.", paramName);
            }

            var spec = Get((AlgorithmId)data[1]);
            var actualType = (ObjectType)data[2];

            if (spec.Family != family || actualType != type)
            {
                throw new ArgumentException(
                    $"{paramName} is {Describe(spec.Family, actualType)} ({spec.Name}); expected {expected}.", paramName);
            }

            int expectedLength = type switch
            {
                ObjectType.PublicKey => spec.PublicKeyLength,
                ObjectType.SecretKey => spec.SecretKeyLength,
                ObjectType.KemCiphertext => spec.KemCiphertextLength,
                ObjectType.Signature => spec.SignatureLength,
                _ => -1,
            };

            if (type == ObjectType.Envelope)
            {
                if (data.Length < spec.MinEnvelopeLength)
                {
                    throw new ArgumentException(
                        $"{paramName} is truncated: a {spec.Name} envelope is at least {spec.MinEnvelopeLength} bytes but got {data.Length}.", paramName);
                }
            }
            else if (data.Length != expectedLength)
            {
                throw new ArgumentException(
                    $"{paramName} has an invalid length for {Describe(family, type)} ({spec.Name}): expected {expectedLength} bytes but got {data.Length}.", paramName);
            }

            return spec;
        }

        /// <summary>Human readable description of a (family, type) pair for error messages.</summary>
        public static string Describe(AlgorithmFamily family, ObjectType type)
        {
            string fam = family switch
            {
                AlgorithmFamily.Kem => "a KEM",
                AlgorithmFamily.MlDsa => "an ML-DSA (Sign/Verify)",
                _ => "an SLH-DSA",
            };
            string kind = type switch
            {
                ObjectType.PublicKey => "public key",
                ObjectType.SecretKey => "secret key",
                ObjectType.KemCiphertext => "ciphertext",
                ObjectType.Envelope => "envelope",
                _ => "signature",
            };
            // KEM envelopes are produced by Hybrid_Encrypt; keep the wording explicit.
            if (family == AlgorithmFamily.Kem && type == ObjectType.Envelope)
            {
                return "a Hybrid_Encrypt envelope";
            }
            return $"{fam} {kind}";
        }

        /// <summary>Encodes an optional context string as UTF-8 and enforces the FIPS 204/205 255-byte limit.</summary>
        public static byte[] EncodeContext(string? context, string paramName)
        {
            if (string.IsNullOrEmpty(context))
            {
                return Array.Empty<byte>();
            }
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(context);
            if (bytes.Length > MaxContextLength)
            {
                throw new ArgumentException(
                    $"{paramName} is too long: {bytes.Length} UTF-8 bytes (maximum {MaxContextLength}).", paramName);
            }
            return bytes;
        }
    }
}
