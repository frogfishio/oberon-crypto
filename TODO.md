# Crypto · what remains

The rule: native code may handle secrets if no branch, table index or early exit depends on a secret. Each such core has to be
traced as optimized machine code. What cannot meet this is left out, never approximated.
See [README.md](README.md) for what is done.

## To build

- [ ] Compare the results again with the `openssl` command, a process of its own that a program in Captain drives, as `tests/tools/public_curves.capt` does: every scheme that it knows, ChaCha20-Poly1305 at every
      cut, ML-KEM-768, key files, and above all X25519MLKEM768 as a whole, which has no answer from outside since 1.1.0. The programs of 1.0.0 that did this, `oracle`, `cuts` and `live`, linked OpenSSL and are gone.
- [ ] Key files for ECDSA and ECDH keys in Crypto.Keys: write public ones, read and write private ones.
- [ ] Signing with ECDSA on P-384. `Generate` takes the curve already.
- [ ] ML-KEM-1024 in Crypto.MLKEM1024. The code takes its size already.

## For 2.0.0

- [ ] The exchange of the text and `associated` must not compile. Both are a STRING today, so `SealTextWith(key, "to: ann", "Meet at noon.", sealed)` gives `Ok`, and the text is lost. A type of its own
      for the second changes the interface, so it cannot come before 2.0.0. It would stand in SecretBox and PasswordBox, for every call that ends in `With`:

      ```oberon
      TYPE Place* = RECORD text*: STRING END;   (* what a message belongs to: a recipient, a file name, a counter *)
      PROCEDURE SealTextWith*(k: Key; text: STRING; place: Place; VAR sealed: BYTES): INTEGER;
      PROCEDURE OpenTextWith*(k: Key; sealed: BYTES; place: Place; VAR text: STRING): INTEGER;

      place.text := "to: ann"; status := SecretBox.SealTextWith(key, "Meet at noon.", place, sealed);
      ```

      A small program showed with 1.4.3 that the exchange is then an error of the compiler. A procedure that makes a Place in the call is not possible, as a function cannot give a record.
      Open: `Crypto.Core.SecretBox` and `Crypto.ExplicitNonce` take arrays of any length, which no record can hold. The messages themselves stay as they are, so 2.0.0 opens what 1.x sealed.

## Open

- [ ] States that hold numbers are wiped by an assignment before a call of SYSTEM.FILL, which the
      language does not promise to keep. Use SYSTEM.WIPE as soon as it takes records and number arrays.
- [ ] Oberon cannot set the processor's data-independent timing bit on Apple silicon.
- [ ] First of all: trace the timing again, and the wiping of states and keys. The programs that were followed for 1.0.0 had C code in them, so their results do not
      count, and the tools are gone. The recorder must not be a part of the program, and the program has to be Oberon alone: `tests/constant-time` and `tests/public-constant-time` are.
- [ ] Argon2id: compute lanes in parallel, since every slow step here favors an attacker.
- [ ] Performance: AES-GCM, SHA-2, SHA-3 and BLAKE still take their input byte by byte and keep their state in arrays.
      ChaCha20 and Poly1305 no longer do.
- [ ] First: what a call leaves on the stack is zeroed by frames that lie where the frame of the call lay, so it depends on how the compiler fills them, on `full`, on counted calls and
      on a frame limit that the language does not promise. Without `-O` 4 bytes stay as they were. Without a new feature of the language, two changes together should end that:
      1. A third procedure between the public one and its work, with a frame of about 256 bytes. The places that are left out near the top then lie where no secret ever was. A mechanical change in 273 procedures, not tried.
      2. Two sweeps from different depths, so that each covers what the other leaves out, in place of `full`, UNPK, ZeroEdge and the counted calls. Tried without the first: all places left out lay in the
         first 116 bytes below the caller. Zeroing would cost about twice as much. Smaller blocks would keep clear of the frame limit.
      Better still is a promise of the language: a call that clears its frame and its registers when it returns.
- [ ] Look at the stack on Linux and with every new compiler, too: `tests/stack` works on macOS arm64 only, and was run with 1.4.3 and 1.4.4. After a trap, and in the registers, nothing is cleared.
      Rule: no document names a compiler as checked before that.
- [ ] SYSTEM.WIPE takes only bytes. The public-key modules overwrite the used stack instead.
- [ ] Test on Windows with `Host.Random`. Trace the timing on Linux and on Windows, with Oberon alone.
- [ ] Hardware instructions for SHA-2 and AES, once the compiler offers them.
