# Changelog

## 1.1.0

- Take random bytes from Host.Random, which is part of Oberon, and no longer from a function of the C library. Nothing in this package is written in
  another language or calls one now. Every name, status and result stays as it was.
- **This needs Oberon 1.4.2 or newer.** An older one stops at `unknown module Host.Random`: update it, or hold 1.0.0 as the README tells under "Install".
- Say in the README that nobody has confirmed the time of a call. The check of 1.0.0 used C code and does not count.
- Take out all figures of speed.
- **The examples heed every status now.** If you have copied `examples/locked-file`, take the new one: when the password could not be read to its line end, the old one
  locked the file with the part that had come. The new one refuses. `examples/file` adds no output of a call that failed, `examples/password` looks at whether another password
  is refused, and the short pieces in the README show the checks. `tests/statuses` plants a failure at each such call and looks at what the program says.
- Make the test of the stack anew. The one of 1.0.0 called the C library. Now lldb looks from outside at a program that is Oberon alone. On macOS arm64 with Oberon 1.4.3 and 1.4.4 it found no secret
  below the caller, without and with `--release`. Linux, other compilers, a program that ends in a trap, and the registers are open: `docs/CHECKS.md`.
- Take out three programs that linked OpenSSL. The tests that run did not need them: the values that OpenSSL and the BLAKE3 authors' code gave stand in the tests, unchanged, for every hash, HMAC,
  HKDF, PBKDF2, Argon2id, scrypt, cipher, curve, RSA and ML-KEM. What went away, and what still covers it:
  - `tests/tools/oracle` made those values again. Now `tests/tools/public_curves.capt` can for ECDH and signing with ECDSA. Nothing does for the rest.
  - `tests/tools/cuts` compared ChaCha20 and Poly1305 with OpenSSL at every cut of lengths up to 5000. `tests/seal` has recorded values of OpenSSL, among them the 57 hard cases that `cuts` found, and
    compares cuts and long texts only with an older implementation of our own.
  - `tests/tools/live` ran ML-KEM-768 and X25519MLKEM768 against OpenSSL with new keys. ML-KEM-768 still has values of NIST, Wycheproof, CCTV and OpenSSL in `tests/public-mlkem`.
    **X25519MLKEM768 as a whole has no answer from outside any more.** Its two parts have, X25519 those of RFC 7748. `tests/public-hybrid` puts public key, ciphertext and secret together from them by hand,
    ML-KEM first, and compares in both directions.
  - A part of `oracle` was a second reader of key files that shared no code with the library. It is gone, too. What it said of each file stands in `tests/public-keys` and `tests/public-keys-hostile`,
    unchanged, but no second reader can judge a new file.
  - Published examples in the tests: RFC 7748 for X25519, RFC 8032 for Ed25519, RFC 6979 for ECDSA, RFC 5903 for ECDH, and those for ML-KEM-768. RSA has none from a standard: its signatures were made by OpenSSL
    and by a model of our own, and OpenSSL accepted them all. XChaCha20 never had a second implementation. `oracle` alone compared its key step with the published example of the draft, 2.2.1.
    The new `tests/seal-key` does that now, through the public interface, together with ChaCha20-Poly1305.
- Take out `tests/tools/apple` and `tests/tools/public_oracle.swift`, which compared ML-KEM-768 with CryptoKit: a package of Oberon holds no program in another language. For 1.0.0 all 200 seeds agreed.
  The Swift program also answered questions on X25519, Ed25519, ECDSA and RSA. None of these comparisons can be made again with what is here. The signatures that CryptoKit made stand in the tests, unchanged.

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
- Compare secrets with Crypto.Equal, which always looks at every byte, and erase them with Crypto.Wipe.
- Give random bytes and unbiased numbers from the operating system with Crypto.Random.
- Provide SHA-1 as Crypto.Legacy.SHA1 for protocols that demand it.
- Provide every algorithm without a heap under Crypto.Core.
- Take one array as input and output in every key derivation, and refuse it where it cannot be right.
- Zero the stack after every call that handles a secret, on success and on failure.
