# Crypto · what remains

The rule: native code may handle secrets if no branch, table index or early exit depends on a secret. Each such core is
traced as optimized assembly with `tests/tools/constant_time`. What cannot meet this is left out, never approximated.
See [README.md](README.md) for what is done.

## To build

- [ ] Key files for ECDSA and ECDH keys in Crypto.Keys: write public ones, read and write private ones.
- [ ] Signing with ECDSA on P-384. `Generate` takes the curve already.
- [ ] ML-KEM-1024 in Crypto.MLKEM1024. The code takes its size already.

## Open

- [ ] States that hold numbers are wiped by an assignment before a call of SYSTEM.FILL, which Oberon 1.2.0 keeps but the
      language does not promise. Use SYSTEM.WIPE as soon as it takes records and number arrays.
- [ ] Oberon cannot set the processor's data-independent timing bit on Apple silicon.
- [ ] Argon2id is several times slower than C code, which favors an attacker. Compute lanes in parallel.
- [ ] Performance: AES-GCM, SHA-2, SHA-3 and BLAKE still take their input byte by byte and keep their state in arrays.
      ChaCha20 and Poly1305 no longer do. `tests/tools/speed` measures.
- [ ] STOPGAP: an allowance of `tests/tools/public_constant_time.capt` names the end of a procedure and a number. It would also cover an
      address or a division there, and one for ChaCha20Poly1305 also covers XChaCha20Poly1305. Until that is repaired, read the lines
      "allowed" of the report. Let it name the module in full and the kind, and follow both clients again.
- [ ] First: what a call leaves on the stack is zeroed by frames that lie where the frame of the call lay, so it depends on how the compiler fills them, on `full`, on counted calls and
      on a frame limit that the language does not promise. Without `-O` 4 bytes stay as they were. Without a new feature of the language, two changes together should end that:
      1. A third procedure between the public one and its work, with a frame of about 256 bytes. The places that are left out near the top then lie where no secret ever was. A mechanical change in 273 procedures, not tried.
      2. Two sweeps from different depths, so that each covers what the other leaves out, in place of `full`, UNPK, ZeroEdge and the counted calls. Tried without the first: all places left out lay in the
         first 116 bytes below the caller. Zeroing would cost about twice as much. Smaller blocks would keep clear of the frame limit.
      Better still is a promise of the language: a call that clears its frame and its registers when it returns.
- [ ] Rule: before README.md or docs/CHECKS.md names a new compiler as supported, `tests/stack` runs with it, with and without `-O`, on macOS arm64 and on Linux x86-64.
- [ ] SYSTEM.WIPE takes only bytes. The public-key modules overwrite the used stack instead.
- [ ] Trace the timing on Linux x86-64. Trace and test on Windows, which needs another binding in Crypto.Internal.Entropy.
- [ ] Hardware instructions for SHA-2 and AES, once the compiler offers them.
