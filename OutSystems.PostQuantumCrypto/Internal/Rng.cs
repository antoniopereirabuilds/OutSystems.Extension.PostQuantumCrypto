using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>
    /// Single process-wide BouncyCastle <see cref="SecureRandom"/>. It holds no secret material of ours and is
    /// thread-safe. Every request draws fresh bytes from the OS CSPRNG
    /// (<c>System.Security.Cryptography.RandomNumberGenerator</c>) via <see cref="CryptoApiRandomGenerator"/>, so there is
    /// no in-process seeded state that could repeat if the runtime were snapshotted, restored or cloned.
    /// </summary>
    internal static class Rng
    {
        public static readonly SecureRandom Instance = new SecureRandom(new CryptoApiRandomGenerator());
    }
}
