# Changelog

## 1.0.0

- Encrypt and authenticate with Crypto.SecretBox, which draws every nonce itself.
- Encrypt long files in chunks with Crypto.SealedFile.
- Encrypt text, bytes and the key of a file with a password in Crypto.PasswordBox.
- Provide ChaCha20-Poly1305, XChaCha20-Poly1305 and AES-GCM with a chosen nonce under Crypto.ExplicitNonce.
- Store and check passwords with Crypto.Password, and derive keys with Crypto.Argon2id. Read old data with Crypto.Scrypt.
- Sign and verify with HMAC over SHA-256, SHA-384 and SHA-512.
- Sign and verify with Crypto.Ed25519, and on P-256 with Crypto.ECDSA. Verify ECDSA on P-384, and RSA with Crypto.RSA.
- Agree on secrets with Crypto.X25519, and on P-256 and P-384 with Crypto.ECDH.
- Encapsulate secrets with ML-KEM-768 in Crypto.MLKEM768, and with the hybrid of TLS 1.3 in Crypto.X25519MLKEM768.
- Read and write key files in PEM and DER with Crypto.Keys.
- Derive keys with HKDF, PBKDF2 and BLAKE3. PBKDF2 also takes a salt inside an array.
- Hash with SHA-2, SHA-3, SHAKE, BLAKE2 and BLAKE3, one-shot or streaming, with the keyed modes of BLAKE2 and BLAKE3.
- Compare secrets in constant time with Crypto.Equal and erase them with Crypto.Wipe.
- Give random bytes and unbiased numbers from the operating system with Crypto.Random.
- Provide SHA-1 as Crypto.Legacy.SHA1 for protocols that demand it.
- Provide every algorithm without a heap under Crypto.Core.
- Take one array as input and output in every key derivation, and refuse it where it cannot be right.
- Zero the stack after every call that handles a secret, on success and on failure.
