using OutSystems.ExternalLibraries.SDK;

namespace OutSystems.PostQuantumCrypto
{
    /// <summary>
    /// One row of the Benchmark action output: timing statistics for one operation of one algorithm.
    /// </summary>
    /// <remarks>Exposed in ODC Studio as the structure <c>BenchmarkResult</c>; Benchmark always returns 41 rows.</remarks>
    [OSStructure(Description = "Timing statistics for one cryptographic operation of one algorithm.")]
    public struct BenchmarkResult
    {
        /// <summary>Operation name: KeyGen, Encapsulate, Decapsulate, Sign, Verify, Encrypt, Decrypt.</summary>
        [OSStructureField(Description = "Operation: KeyGen, Encapsulate, Decapsulate, Sign, Verify, Encrypt or Decrypt.", Length = 50)]
        public string Operation;

        /// <summary>Algorithm / level name (e.g. MLKEM768_X25519, SLHDSA_SHA2_128s, RSA-2048).</summary>
        [OSStructureField(Description = "Algorithm or level name, e.g. MLKEM768_X25519, MLDSA65_ED25519, SLHDSA_SHA2_128s, RSA-2048.", Length = 100)]
        public string Algorithm;

        /// <summary>Average duration in milliseconds.</summary>
        [OSStructureField(Description = "Average duration in milliseconds.", Decimals = 4)]
        public decimal AverageMs;

        /// <summary>Fastest iteration in milliseconds.</summary>
        [OSStructureField(Description = "Fastest iteration in milliseconds.", Decimals = 4)]
        public decimal MinMs;

        /// <summary>Slowest iteration in milliseconds.</summary>
        [OSStructureField(Description = "Slowest iteration in milliseconds.", Decimals = 4)]
        public decimal MaxMs;

        /// <summary>
        /// Size in bytes of the operation's main output: public key (KeyGen; for RSA-2048 the modulus size, 256),
        /// ciphertext (Encapsulate/Encrypt), shared secret or plaintext (Decapsulate/Decrypt), signature (Sign/Verify).
        /// </summary>
        [OSStructureField(Description = "Size in bytes of the main output: public key (KeyGen), ciphertext (Encapsulate/Encrypt), shared secret/plaintext (Decapsulate/Decrypt), signature (Sign/Verify).")]
        public int OutputSizeBytes;

        /// <summary>Number of iterations actually measured.</summary>
        [OSStructureField(Description = "Number of iterations actually measured (may be lower than requested due to caps or the time budget).")]
        public int Iterations;

        /// <summary>True when the row was not run because the time budget was exhausted.</summary>
        [OSStructureField(Description = "True when this row was not measured because the benchmark time budget was exhausted.")]
        public bool Skipped;
    }
}
