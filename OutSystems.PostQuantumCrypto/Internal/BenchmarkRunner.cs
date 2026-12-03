using System;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>
    /// Time-budgeted benchmark of every algorithm exposed by the library plus an RSA-2048 baseline.
    /// Rows are produced in a fixed order (KEM, ML-DSA, RSA, SLH-DSA); once the budget is exhausted
    /// the current row stops after its in-flight iteration and all remaining rows are marked Skipped.
    /// </summary>
    internal static class BenchmarkRunner
    {
        /// <summary>Hard time budget of one Benchmark call (well under the ~95 s ODC limit, to limit CPU burn).</summary>
        public static readonly TimeSpan DefaultBudget = TimeSpan.FromSeconds(25);
        public const int DefaultIterations = 20;
        public const int MaxIterations = 200;
        public const int SlhDsaMaxIterations = 3;
        public const int RsaKeyGenMaxIterations = 5;
        public const string RsaKeyGenName = "RSA-2048";
        public const string RsaOaepName = "RSA-2048 OAEP-SHA256";
        public const string RsaPssName = "RSA-2048 PSS-SHA256";
        public const string SlhDsaPrefix = "SLHDSA_";

        /// <summary>Total number of rows always returned (measured or skipped).</summary>
        public static int ExpectedRowCount =>
            Format.Family(AlgorithmFamily.Kem).Count() * 3
            + Format.Family(AlgorithmFamily.MlDsa).Count() * 3
            + 5
            + Format.Family(AlgorithmFamily.SlhDsa).Count() * 3;

        public static List<BenchmarkResult> Run(PostQuantumCrypto pqc, int iterations, TimeSpan budget)
        {
            int n = iterations <= 0 ? DefaultIterations : Math.Min(iterations, MaxIterations);
            var run = new Session(budget);

            byte[] message = new byte[1024];
            Rng.Instance.NextBytes(message);

            // --- Hybrid KEM ---
            foreach (AlgorithmSpec spec in Format.Family(AlgorithmFamily.Kem))
            {
                byte[] pk = Array.Empty<byte>(), sk = Array.Empty<byte>(), ct = Array.Empty<byte>();
                run.Measure("KeyGen", spec.Name, n, true, () => { pqc.Kem_GenerateKeyPair(spec.Name, out pk, out sk); return pk.Length; });
                run.Measure("Encapsulate", spec.Name, n, true, () => { pqc.Kem_Encapsulate(pk, out ct, out byte[] ss); CryptographicOperations.ZeroMemory(ss); return ct.Length; });
                run.Measure("Decapsulate", spec.Name, n, true, () => { pqc.Kem_Decapsulate(sk, ct, out byte[] ss); int len = ss.Length; CryptographicOperations.ZeroMemory(ss); return len; });
            }

            // --- ML-DSA (hybrid and pure) ---
            foreach (AlgorithmSpec spec in Format.Family(AlgorithmFamily.MlDsa))
            {
                byte[] pk = Array.Empty<byte>(), sk = Array.Empty<byte>(), sig = Array.Empty<byte>();
                run.Measure("KeyGen", spec.Name, n, true, () => { pqc.Sign_GenerateKeyPair(spec.Name, out pk, out sk); return pk.Length; });
                run.Measure("Sign", spec.Name, n, true, () => { pqc.Sign(sk, message, string.Empty, out sig); return sig.Length; });
                run.Measure("Verify", spec.Name, n, true, () =>
                {
                    pqc.Verify(pk, message, sig, string.Empty, out bool ok);
                    if (!ok) throw new InvalidOperationException($"Benchmark self-check failed for {spec.Name}.");
                    return sig.Length;
                });
            }

            // --- RSA-2048 baseline ---
            {
                AsymmetricCipherKeyPair? rsa = null;
                byte[] secret = new byte[32];
                Rng.Instance.NextBytes(secret);
                byte[] rsaCt = Array.Empty<byte>(), rsaSig = Array.Empty<byte>();

                run.Measure("KeyGen", RsaKeyGenName, Math.Min(n, RsaKeyGenMaxIterations), false, () =>
                {
                    var gen = new RsaKeyPairGenerator();
                    gen.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), Rng.Instance, 2048, 100));
                    rsa = gen.GenerateKeyPair();
                    return ((RsaKeyParameters)rsa.Public).Modulus.BitLength / 8;
                });
                run.Measure("Encrypt", RsaOaepName, n, true, () =>
                {
                    var oaep = new OaepEncoding(new RsaBlindedEngine(), new Sha256Digest(), new Sha256Digest(), null);
                    oaep.Init(true, new ParametersWithRandom(rsa!.Public, Rng.Instance));
                    rsaCt = oaep.ProcessBlock(secret, 0, secret.Length);
                    return rsaCt.Length;
                });
                run.Measure("Decrypt", RsaOaepName, n, true, () =>
                {
                    var oaep = new OaepEncoding(new RsaBlindedEngine(), new Sha256Digest(), new Sha256Digest(), null);
                    oaep.Init(false, rsa!.Private);
                    return oaep.ProcessBlock(rsaCt, 0, rsaCt.Length).Length;
                });
                run.Measure("Sign", RsaPssName, n, true, () =>
                {
                    var pss = new PssSigner(new RsaBlindedEngine(), new Sha256Digest(), 32);
                    pss.Init(true, new ParametersWithRandom(rsa!.Private, Rng.Instance));
                    pss.BlockUpdate(message, 0, message.Length);
                    rsaSig = pss.GenerateSignature();
                    return rsaSig.Length;
                });
                run.Measure("Verify", RsaPssName, n, true, () =>
                {
                    var pss = new PssSigner(new RsaBlindedEngine(), new Sha256Digest(), 32);
                    pss.Init(false, rsa!.Public);
                    pss.BlockUpdate(message, 0, message.Length);
                    if (!pss.VerifySignature(rsaSig)) throw new InvalidOperationException("Benchmark self-check failed for RSA-PSS.");
                    return rsaSig.Length;
                });
            }

            // --- SLH-DSA (slowest last, iterations capped) ---
            int slhN = Math.Min(n, SlhDsaMaxIterations);
            foreach (AlgorithmSpec spec in Format.Family(AlgorithmFamily.SlhDsa))
            {
                string name = SlhDsaPrefix + spec.Name;
                byte[] pk = Array.Empty<byte>(), sk = Array.Empty<byte>(), sig = Array.Empty<byte>();
                run.Measure("KeyGen", name, slhN, false, () => { pqc.SlhDsa_GenerateKeyPair(spec.Name, out pk, out sk); return pk.Length; });
                run.Measure("Sign", name, slhN, false, () => { pqc.SlhDsa_Sign(sk, message, string.Empty, out sig); return sig.Length; });
                run.Measure("Verify", name, slhN, false, () =>
                {
                    pqc.SlhDsa_Verify(pk, message, sig, string.Empty, out bool ok);
                    if (!ok) throw new InvalidOperationException($"Benchmark self-check failed for {name}.");
                    return sig.Length;
                });
            }

            return run.Results;
        }

        private sealed class Session
        {
            private readonly Stopwatch _total = Stopwatch.StartNew();
            private readonly TimeSpan _budget;

            public Session(TimeSpan budget) => _budget = budget;

            public List<BenchmarkResult> Results { get; } = new();

            private bool Exhausted => _total.Elapsed >= _budget;

            /// <summary>Runs <paramref name="op"/> up to <paramref name="iterations"/> times; returns the output size.</summary>
            public void Measure(string operation, string algorithm, int iterations, bool warmUp, Func<int> op)
            {
                if (Exhausted)
                {
                    Results.Add(new BenchmarkResult
                    {
                        Operation = operation,
                        Algorithm = algorithm,
                        Skipped = true,
                    });
                    return;
                }

                if (warmUp)
                {
                    op(); // JIT / cache warm-up, not timed
                }

                double min = double.MaxValue, max = 0, sum = 0;
                int count = 0, size = 0;
                for (int i = 0; i < iterations; i++)
                {
                    long start = Stopwatch.GetTimestamp();
                    size = op();
                    double ms = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                    min = Math.Min(min, ms);
                    max = Math.Max(max, ms);
                    sum += ms;
                    count++;
                    if (Exhausted)
                    {
                        break;
                    }
                }

                Results.Add(new BenchmarkResult
                {
                    Operation = operation,
                    Algorithm = algorithm,
                    AverageMs = ToMs(sum / count),
                    MinMs = ToMs(min),
                    MaxMs = ToMs(max),
                    OutputSizeBytes = size,
                    Iterations = count,
                    Skipped = false,
                });
            }

            private static decimal ToMs(double value) => Math.Round((decimal)value, 4);
        }
    }
}
