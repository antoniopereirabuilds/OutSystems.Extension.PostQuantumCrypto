using System;
using System.Threading;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>
    /// Per-instance (per ODC/Lambda execution environment) throttle for the Benchmark action: a new run is refused
    /// if the previous run started less than <see cref="MinInterval"/> ago. The only state is one timestamp updated
    /// with <see cref="Interlocked"/>; it holds no secret material. Concurrent instances each keep their own timestamp,
    /// so this limits CPU burn per instance, not globally: consumers must still restrict who can call Benchmark.
    /// </summary>
    internal static class BenchmarkThrottle
    {
        /// <summary>Minimum time between the starts of two Benchmark runs on the same instance.</summary>
        public static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(60);

        private const long NoRun = long.MinValue;

        private static long _lastStartMs = NoRun;

        /// <summary>
        /// Monotonic clock in milliseconds. Test hook only (visible to the test assembly via InternalsVisibleTo):
        /// tests replace it to simulate the passage of time without real waits.
        /// </summary>
        internal static Func<long> Clock = static () => Environment.TickCount64;

        /// <summary>
        /// Atomically records a new run start if the previous one started at least <see cref="MinInterval"/> ago.
        /// </summary>
        /// <param name="retryAfter">When refused, the time left until a new run is allowed; otherwise zero.</param>
        /// <returns>True if the caller may run the benchmark now.</returns>
        public static bool TryAcquire(out TimeSpan retryAfter)
        {
            long minIntervalMs = (long)MinInterval.TotalMilliseconds;

            while (true)
            {
                long last = Interlocked.Read(ref _lastStartMs);
                long now = Clock();
                if (last != NoRun)
                {
                    long elapsed = now - last;
                    // The clock is monotonic, so a negative elapsed time only means another thread recorded a later
                    // start after we read the clock: that run is inside the window too, so refuse.
                    if (elapsed < minIntervalMs)
                    {
                        retryAfter = TimeSpan.FromMilliseconds(Math.Min(minIntervalMs, minIntervalMs - elapsed));
                        return false;
                    }
                }

                if (Interlocked.CompareExchange(ref _lastStartMs, now, last) == last)
                {
                    retryAfter = TimeSpan.Zero;
                    return true;
                }
                // Another thread won the race; re-evaluate against its timestamp.
            }
        }

        /// <summary>Test hook: forgets the previous run and restores the real clock.</summary>
        internal static void Reset()
        {
            Clock = static () => Environment.TickCount64;
            Interlocked.Exchange(ref _lastStartMs, NoRun);
        }
    }
}
