PostQuantumCrypto lets ODC applications encrypt data and sign documents with post-quantum algorithms standardised by NIST (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), combined by default with classical algorithms so an attacker must break both.

Key capabilities:
Encrypt and decrypt data for a recipient in one call, as one envelope protected with hybrid key exchange and AES-256-GCM.
Sign and verify messages with hybrid or pure ML-DSA, or hash-based SLH-DSA for long-lived signatures.
Generate key pairs and exchange shared secrets with hybrid key encapsulation.
Measure algorithm speed on your ODC runtime with an admin-only benchmark.

Keys, envelopes and signatures are Binary Data. Secret keys must stay in server actions, encryption does not identify the sender, each call is limited to about 5.5 MB of input plus output, and this is not a FIPS 140-3 validated module.

Ideal for apps that must protect stored or exchanged data against future quantum attacks.
