# Changelog

## 0.1.0

The first release.

- Hashes: SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256, SHA3-224 to
  SHA3-512, BLAKE2b and BLAKE2s (keyed, any digest size), through one
  engine, `Crypto.Hash`; SHAKE128, SHAKE256 and cSHAKE;
  BLAKE3 as a hash, a keyed hash and a key derivation function.
- MACs: HMAC over any of the hashes, with truncated-tag verification;
  KMAC128, KMAC256 and KMACXOF.
- Key derivation: HKDF over any of the hashes.
- Authenticated encryption: `Crypto.Aead` seals and opens sequences of
  records under ChaCha20-Poly1305, XChaCha20-Poly1305, AES-128-GCM and
  AES-256-GCM, with TLS 1.3 record nonces. `Crypto.Hazmat` has the
  constructions with explicit nonces, and ChaCha20, Poly1305, a bitsliced
  table-free AES and GHASH under them.
- The field, scalar and group arithmetic of edwards25519 in
  `Crypto.Hazmat`, under the signatures to come.
- Everything is written to run in constant time, holds its secrets in
  arrays that `Wipe` and `Finish` clear, and allocates nothing.
