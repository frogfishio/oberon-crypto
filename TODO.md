# Crypto · reviewed provider boundary and secure randomness

Phase 5 · @oberon/crypto is reserved. No reviewed cryptographic provider or checked general-purpose entropy API is currently bound. Stdlib Random is deterministic. File staging randomness is private to the host implementation. Neither is a public entropy source. Keep providers out of stdlib. Native BLAKE3 is the scoped exception to provider-backed primitives and requires independent review.

## First client to enable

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

Check rc before using the bytes. Track cleanup separately. The example represents public random material. Keep private keys inside the provider.

```oberon
PROCEDURE Open*(VAR p: Provider): INTEGER;
PROCEDURE RandomBytes*(VAR p: Provider; VAR dst: ARRAY OF BYTE;
                       start, count: INTEGER): INTEGER;
PROCEDURE GenerateKey*(VAR p: Provider; purpose: INTEGER; VAR key: Key): INTEGER;
PROCEDURE Destroy*(VAR key: Key): INTEGER;
PROCEDURE Close*(VAR p: Provider): INTEGER;
```

## Delivery and checks

- [ ] Select a maintained, reviewed provider and pin an audited version and supported target list. Specify ABI, key lifetime, capability discovery, entropy readiness and provider error translation. Require a checked host boundary with opaque identities. No unreviewed fallback. Return Unavailable for missing capabilities and Busy if closing with dependent keys.
- [ ] Start with an atomic RandomBytes operation. Bound a request to a published scratch capacity, initially 256 bytes. Validate the entire interval first. Accumulate short entropy reads privately and publish only a full successful result. Retry WouldBlock when readiness returns. On failure discard partial bytes and require provider-side cleansing. Reject oversized requests before changing any destination byte.
- [ ] Add provider-backed, purpose-specific authenticated encryption with explicit associated data, opaque keys and a provider-controlled nonce uniqueness policy. Keep message-size limits explicit. Never release unauthenticated plaintext, reuse a nonce on retry, or promise secure erasure of arbitrary managed values. Expose AuthenticationFailed without distinguishing tag, key or ciphertext mismatch.
- [ ] Validate with the selected provider's published known-answer vectors and independent verification. Include empty messages, changed associated data, a flipped ciphertext bit and a modified tag. Preserve a sentinel output on each rejection. Test aliases after Destroy, cross-provider key misuse, short entropy reads followed by failure, refusal at 257 bytes, two live providers and cleanup under cancellation. Keep scripted entropy strictly within the test package. Passing a statistical smoke test establishes no security property.

## Residiuum · P2

- [ ] Bind OpenSSL 3 through checked EXTERN. Fill exactly the requested range from RAND_bytes, compare equal-length spans using CRYPTO_memcmp, provide one-shot SHA-256 and opaque Ed25519 keys. Import a 32-byte seed, derive a 32-byte public key and sign or verify 64-byte signatures. Test RFC 8032 vectors and altered messages. Release all provider objects. Implement reviewed native BLAKE3 hash and derive_key with 32-byte output using SYSTEM modular words. Check all 16 testkit cases and the exact 72-byte derivation input. Inspect optimized erasure paths. Never retain secrets in immutable values.

See the [dependency gates](../oberon-ecosystem/specifications/RESIDIUUM.md).
