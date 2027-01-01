# @oberon/crypto

What is planned and not done. What the library does belongs in its README.

The library is native Oberon: hashes, MACs, key derivation and
authenticated encryption are written here, in constant time, and checked
against the published vectors. The first plan bound a reviewed provider
(OpenSSL 3) for everything secret. What that plan said still applies where
the native primitives do not reach it: randomness from the operating
system.

## Entropy: the next part

The library cannot make a key or a random nonce: nothing in Oberon or the
standard library gives random bytes from the operating system (Stdlib
Random is deterministic, and the file layer's staging randomness is private
to the host). This is the first part still to build, and it keeps its plan:

```oberon
IMPORT C := Crypto;
VAR p: C.Provider; bytes: ARRAY 32 OF BYTE; rc, cleanup: INTEGER;
BEGIN
  rc := C.Open(p);
  IF rc = C.Ok THEN
    rc := C.RandomBytes(p, bytes, 0, LEN(bytes));
    cleanup := C.Close(p)
  END
```

```oberon
PROCEDURE Open*(VAR p: Provider): INTEGER;
PROCEDURE RandomBytes*(VAR p: Provider; VAR dst: ARRAY OF BYTE;
                       start, count: INTEGER): INTEGER;
PROCEDURE Close*(VAR p: Provider): INTEGER;
```

Check rc before using the bytes; track cleanup separately. The OS source
(`getrandom(2)` on Linux) goes through a checked host boundary with an
opaque identity. There is no deterministic or unreviewed fallback: a
missing source returns Unavailable.

**Refusal and cleanup.**

- RandomBytes is atomic. A request is bounded by a published scratch
  capacity (LIMITS.md, with the reason; 256 bytes in the first plan, to be
  justified or replaced by a caller-chosen bound). The whole interval is
  validated first, and an oversized request is refused before any
  destination byte changes.
- Short reads from the OS are accumulated privately, and only a full,
  successful result is published. WouldBlock is retried when the source is
  ready. On failure the partial bytes are wiped and discarded; the caller
  treats any bytes from a failed call as unusable.
- Supply failures and cleanup failures are reported separately. A provider
  is released once; Close with keys still depending on it returns Busy.
- With entropy in, the library gains `GenerateKey` (into an `Aead.Key`) and
  a Seal that draws its own nonce, as kiku-crypto's `Crypto::Seal` does.

**Tests.** Short entropy reads followed by success, and followed by
failure; refusal one byte past the limit, with the destination unchanged;
misuse after Destroy or Close traps; two live providers at once; cleanup
when a caller stops early. Scripted entropy stays inside the test package.
A statistical smoke test establishes no security property and is not one
of the checks.

## UUID v4: the first client of entropy

The entropy part is optional to the rest of the package: hashing, MACs and
sealing stay usable without it. Its first client is UUID v4.

Start with a client that calls `Crypto.RandomBytes(provider, bytes, 0, 16)`
before settling the signature. A separate consumer feeds
`UUID.FromRandomV4` only after full success; neither library imports the
other. The caller owns the provider handle and the destination.

**Acceptance.** 16 injected zero bytes give
00000000-0000-4000-8000-000000000000. A short fill, and a provider refusal,
each leave the previous UUID as it was. Constructing from a partial buffer
traps. Live checks run on each OS once its source is bound.

## What the native primitives replace, and why

- **The OpenSSL route for SHA-256, CRYPTO_memcmp and AEAD.** The first plan
  bound OpenSSL 3 through EXTERN for one-shot SHA-256, constant-time
  comparison and provider-backed authenticated encryption, because no
  reviewed Oberon primitive existed. Native SHA-2, SHA-3, BLAKE2, HMAC,
  KMAC, HKDF, `Bytes.Equal`, ChaCha20-Poly1305, XChaCha20-Poly1305 and
  AES-GCM now pass CAVP, RFC and Wycheproof vectors on every build, and
  need no foreign library, ABI pin or per-target provider. The AEAD
  requirements of the old plan hold, natively: explicit associated data,
  a nonce sequence the library owns (`Crypto.Aead`), no unauthenticated
  plaintext released, one failure result that does not say what was wrong.
- **The native-only-BLAKE3 rule.** BLAKE3 was to be the one primitive
  written natively, as the scoped exception to provider-backed
  cryptography. Native is now the rule, not the exception, and
  `Crypto.Blake3` is written like the rest, with output of any length.
- **Opaque keys inside a provider.** Keys are records the caller owns and
  wipes (`Aead.Key`, the sealers, `Hkdf.Prk`); the compiler does not stop
  them being copied (NEEDS.md#linear-records). The old plan's rule stays:
  never keep a secret in an immutable value, and never promise erasure of
  arbitrary managed values.
- **Ed25519 through OpenSSL.** Signatures come natively, with the curves
  below; RFC 8032's vectors and altered messages remain the check.

## Primitives still to port

- Argon2 (RFC 9106). Its memory is sized at run time, in a Storage buffer,
  which `SYSTEM.WIPE` clears since Oberon 1.3.
- Curves and signatures: X25519, Ed25519, ECDSA and ECDH over P-256 and
  P-384, then RSA verification. Field arithmetic first, in the same
  constant-time discipline.
- Post-quantum: ML-KEM and ML-DSA (FIPS 203, 204), SLH-DSA (FIPS 205).
- HPKE (RFC 9180), once X25519 and the KEMs are in.
- AES-GCM-SIV (RFC 8452) and Polyval, which kiku-crypto has.

## Oberon Patterns

Every primitive follows the pattern for incremental computations: Start,
Update any number of times, Finish, with a one-call form beside it. States
are records the caller owns; nothing allocates. Algorithms are constants
dispatched by one engine (`Crypto.Hash`, `Crypto.Aead`) rather than a module
each, so `Crypto.Hash` serves HMAC and HKDF over every hash. Programming
errors (a wrong length, a state used after Finish) trap; a forged message is
a FALSE result. Secrets kept between calls live in byte arrays so that
`SYSTEM.WIPE` can clear them. The entropy provider will follow preflight
and commit: validate the whole request, fill privately, publish once.
