using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace OutSystems.PostQuantumCrypto.Internal
{
    /// <summary>AES-256-GCM (BouncyCastle, managed) with a 12-byte nonce and 16-byte tag.</summary>
    internal static class Aead
    {
        /// <summary>Encrypts <paramref name="plaintext"/> into <paramref name="output"/> (ciphertext followed by tag).</summary>
        public static void Encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext, byte[] output, int outputOffset)
        {
            var gcm = new GcmBlockCipher(AesUtilities.CreateEngine());
            gcm.Init(true, new AeadParameters(new KeyParameter(key), Format.TagLength * 8, nonce, aad));
            int n = gcm.ProcessBytes(plaintext, 0, plaintext.Length, output, outputOffset);
            gcm.DoFinal(output, outputOffset + n);
        }

        /// <summary>Decrypts and authenticates; throws <see cref="InvalidCipherTextException"/> on tag mismatch.</summary>
        public static byte[] Decrypt(byte[] key, byte[] nonce, byte[] aad, byte[] input, int offset, int length)
        {
            var gcm = new GcmBlockCipher(AesUtilities.CreateEngine());
            gcm.Init(false, new AeadParameters(new KeyParameter(key), Format.TagLength * 8, nonce, aad));
            byte[] buffer = new byte[gcm.GetOutputSize(length)];
            try
            {
                int n = gcm.ProcessBytes(input, offset, length, buffer, 0);
                n += gcm.DoFinal(buffer, n);
                if (n != buffer.Length)
                {
                    byte[] trimmed = buffer.AsSpan(0, n).ToArray();
                    CryptographicOperations.ZeroMemory(buffer);
                    return trimmed;
                }
                return buffer;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(buffer);
                throw;
            }
        }
    }
}
