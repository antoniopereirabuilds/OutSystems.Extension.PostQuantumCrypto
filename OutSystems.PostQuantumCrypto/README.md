# OutSystems.PostQuantumCrypto

ODC External Library exposing post-quantum hybrid key exchange (ML-KEM + X25519/X448), hybrid envelope
encryption (KEM + AES-256-GCM), hybrid/pure ML-DSA signatures and SLH-DSA signatures (NIST FIPS 203/204/205),
implemented with BouncyCastle.Cryptography 2.7.0 (pure managed C#). Not a FIPS 140-3 validated module.

- Build: `dotnet build OutSystems.PostQuantumCrypto.slnx`
- Test: `dotnet test OutSystems.PostQuantumCrypto.slnx`
- Package: run `generate_upload_package.ps1` (Windows) or the bash commands in the root README. Both run the tests,
  publish for `linux-x64` into a clean `publish/` folder and write `PostQuantumCrypto_Asset.zip` at the repository root,
  including `LICENSE` and `THIRD-PARTY-NOTICES.txt`.

See the repository root `README.md` for the full documentation (actions, binary formats, combiner, sizes, and the
security guidance on sender authentication, key storage, key rotation, associated data and replay).
