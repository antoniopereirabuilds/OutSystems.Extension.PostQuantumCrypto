using System.Text;

namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Shared helpers and expected sizes (FIPS 203/204/205 raw sizes + 3-byte header + classical overhead).
    /// </summary>
    internal static class TestHelpers
    {
        public const int Header = 3;

        public static readonly PostQuantumCrypto Sut = new();

        public static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

        /// <summary>Returns a copy of <paramref name="data"/> with one bit flipped at <paramref name="index"/>.</summary>
        public static byte[] Flip(byte[] data, int index)
        {
            byte[] copy = (byte[])data.Clone();
            copy[index] ^= 0x01;
            return copy;
        }

        public static byte[] RandomBytes(int length)
        {
            byte[] b = new byte[length];
            Random.Shared.NextBytes(b);
            return b;
        }
    }
}
