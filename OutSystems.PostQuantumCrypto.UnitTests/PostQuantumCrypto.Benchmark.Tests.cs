using System.Diagnostics;
using OutSystems.PostQuantumCrypto.Internal;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Benchmark action: returns a row for every operation/algorithm (KEM, ML-DSA, RSA baseline, SLH-DSA),
    /// honours iteration caps, respects its 25 s time budget by marking unreached rows as skipped, and is throttled
    /// to one run per 60 s per instance. Throttle tests drive <see cref="BenchmarkThrottle.Clock"/> instead of waiting.
    /// The throttle is process-wide state, so every test in this class resets it (xUnit runs one class sequentially,
    /// and no other test class touches the throttle).
    /// </summary>
    public sealed class BenchmarkTests : IDisposable
    {
        public BenchmarkTests() => BenchmarkThrottle.Reset();

        public void Dispose() => BenchmarkThrottle.Reset();

        #region Helper Methods

        /// <summary>Installs a fake monotonic clock and returns a setter for its current value (ms).</summary>
        private static Action<long> FakeClock(long startMs)
        {
            long now = startMs;
            BenchmarkThrottle.Clock = () => Interlocked.Read(ref now);
            return v => Interlocked.Exchange(ref now, v);
        }

        #endregion

        #region Benchmark runs

        [Fact]
        public void Benchmark_OneIteration_ReturnsAllRowsMeasured()
        {
            var sw = Stopwatch.StartNew();
            TestHelpers.Sut.Benchmark(1, out List<BenchmarkResult> rows);
            sw.Stop();

            Assert.Equal(BenchmarkRunner.ExpectedRowCount, rows.Count);
            Assert.All(rows, r =>
            {
                Assert.False(r.Skipped, $"{r.Operation} {r.Algorithm} unexpectedly skipped");
                Assert.Equal(1, r.Iterations);
                Assert.True(r.MinMs <= r.AverageMs && r.AverageMs <= r.MaxMs);
                Assert.True(r.OutputSizeBytes > 0);
            });
            Assert.True(sw.Elapsed < BenchmarkRunner.DefaultBudget + TimeSpan.FromSeconds(15), $"Benchmark took {sw.Elapsed}");

            // Spot-check coverage and output sizes.
            Assert.Contains(rows, r => r.Operation == "Encapsulate" && r.Algorithm == "MLKEM768_X25519" && r.OutputSizeBytes == 3 + 1088 + 32);
            Assert.Contains(rows, r => r.Operation == "Sign" && r.Algorithm == "MLDSA87" && r.OutputSizeBytes == 3 + 4627);
            Assert.Contains(rows, r => r.Operation == "Encrypt" && r.Algorithm == BenchmarkRunner.RsaOaepName && r.OutputSizeBytes == 256);
            Assert.Contains(rows, r => r.Operation == "Sign" && r.Algorithm == "SLHDSA_SHA2_128s" && r.OutputSizeBytes == 3 + 7856);

            // A second call right after the first is refused by the per-instance throttle.
            var ex = Assert.Throws<InvalidOperationException>(() => TestHelpers.Sut.Benchmark(1, out _));
            Assert.Contains("Benchmark refused", ex.Message);
        }

        [Fact]
        public void Benchmark_TinyBudget_MarksRemainingRowsSkippedAndStopsEarly()
        {
            var sw = Stopwatch.StartNew();
            List<BenchmarkResult> rows = BenchmarkRunner.Run(TestHelpers.Sut, 3, TimeSpan.FromMilliseconds(150));
            sw.Stop();

            Assert.Equal(BenchmarkRunner.ExpectedRowCount, rows.Count);
            Assert.Contains(rows, r => !r.Skipped);
            Assert.Contains(rows, r => r.Skipped);
            // Every SLH-DSA row (the slow tail) is skipped.
            Assert.All(rows.Where(r => r.Algorithm.StartsWith(BenchmarkRunner.SlhDsaPrefix)), r => Assert.True(r.Skipped));
            Assert.All(rows.Where(r => r.Skipped), r =>
            {
                Assert.Equal(0, r.Iterations);
                Assert.Equal(0m, r.AverageMs);
            });
            // Once skipping starts, all later rows are skipped too.
            int firstSkipped = rows.FindIndex(r => r.Skipped);
            Assert.All(rows.Skip(firstSkipped), r => Assert.True(r.Skipped));
            // Overrun is bounded by the single in-flight operation.
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"Benchmark took {sw.Elapsed}");
        }

        [Fact]
        public void Benchmark_IterationCaps_AreApplied()
        {
            List<BenchmarkResult> rows = BenchmarkRunner.Run(TestHelpers.Sut, 4, TimeSpan.FromSeconds(1.5));

            Assert.All(rows.Where(r => !r.Skipped && r.Algorithm == "MLKEM768_X25519"), r => Assert.Equal(4, r.Iterations));
            Assert.All(rows.Where(r => !r.Skipped && r.Algorithm.StartsWith(BenchmarkRunner.SlhDsaPrefix)),
                r => Assert.True(r.Iterations <= BenchmarkRunner.SlhDsaMaxIterations));
        }

        #endregion

        #region Budget and throttle

        [Fact]
        public void Benchmark_DefaultBudget_Is25Seconds_AndThrottleIs60Seconds()
        {
            Assert.Equal(TimeSpan.FromSeconds(25), BenchmarkRunner.DefaultBudget);
            Assert.Equal(TimeSpan.FromSeconds(60), BenchmarkThrottle.MinInterval);
        }

        [Fact]
        public void BenchmarkThrottle_RefusesWithin60sOfPreviousStart_AllowsAfter()
        {
            Action<long> setNow = FakeClock(1_000_000);

            Assert.True(BenchmarkThrottle.TryAcquire(out TimeSpan first));
            Assert.Equal(TimeSpan.Zero, first);

            setNow(1_000_000 + 59_999);
            Assert.False(BenchmarkThrottle.TryAcquire(out TimeSpan retry));
            Assert.Equal(TimeSpan.FromMilliseconds(1), retry);

            setNow(1_000_000 + 60_000);
            Assert.True(BenchmarkThrottle.TryAcquire(out _));

            // The window restarts from the new run's start.
            setNow(1_000_000 + 60_000 + 30_000);
            Assert.False(BenchmarkThrottle.TryAcquire(out TimeSpan retry2));
            Assert.Equal(TimeSpan.FromSeconds(30), retry2);
        }

        [Fact]
        public void BenchmarkThrottle_ConcurrentCallers_ExactlyOneAcquires()
        {
            FakeClock(5_000);
            int acquired = 0;

            Parallel.For(0, 64, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
            {
                if (BenchmarkThrottle.TryAcquire(out _))
                {
                    Interlocked.Increment(ref acquired);
                }
            });

            Assert.Equal(1, acquired);
        }

        [Fact]
        public void BenchmarkThrottle_ConcurrentCallersWithAdvancingClock_ExactlyOneAcquires()
        {
            // Every clock read returns a later time (still well inside the 60 s window), so threads that read the
            // clock in different orders than they reach the compare-exchange cannot both acquire.
            long tick = 5_000;
            BenchmarkThrottle.Clock = () => Interlocked.Increment(ref tick);
            int acquired = 0;

            Parallel.For(0, 256, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
            {
                if (BenchmarkThrottle.TryAcquire(out _))
                {
                    Interlocked.Increment(ref acquired);
                }
            });

            Assert.Equal(1, acquired);
        }

        [Fact]
        public void Benchmark_CalledWithinThrottleWindow_ThrowsClearErrorWithoutRunning()
        {
            Action<long> setNow = FakeClock(10_000);
            Assert.True(BenchmarkThrottle.TryAcquire(out _)); // simulates a run that just started

            setNow(10_000 + 15_000);
            var sw = Stopwatch.StartNew();
            var ex = Assert.Throws<InvalidOperationException>(() => TestHelpers.Sut.Benchmark(5, out List<BenchmarkResult> rows));
            sw.Stop();

            Assert.Contains("less than 60 s ago", ex.Message);
            Assert.Contains("Try again in about 45 s", ex.Message);
            Assert.Contains("admin-only", ex.Message);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), "A refused call must not run the benchmark");
        }

        #endregion
    }
}
