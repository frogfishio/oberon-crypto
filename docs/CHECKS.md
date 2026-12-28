# How it is checked

The tests run on macOS arm64 and Linux x86-64 with Oberon 1.2.0+build-1 and 1.3.1+build-794, in debug and optimized builds, with and without a heap. On macOS the builds without a heap
have run with 1.2.0 only.

**Results.** Against OpenSSL 4.1.0 and the C code of the BLAKE3 authors: every length
around the block limits, every two-part split, published examples, Poly1305 around its modulus and where each single carry matters, and AES-GCM with nonces
of 1 to 128 bytes and a block counter that wraps. The chunked format also against the Rust crate age 0.11.5. XChaCha20 has
no second implementation here: its key step is taken from the ChaCha20 of OpenSSL, and gives the published example.

**Refusals.** Every one-bit change of tag, text, nonce, key and associated data of a short message, every cut, wrong
key lengths, closed states, and a random source that fails at each call.

**One array for input and output.** `tests/overlap` calls every public procedure where one array can be both twice, once with an array of its own for the result and
once with an input as the result. Both must give the same, or the call must refuse and change nothing.

**Constant time, on macOS arm64 only.** Two tools, written for this library, looked at the machine code that Oberon 1.2.0+build-1 and 1.3.1+build-794 make there with `-O`. On any other version or
target, Linux x86-64 included, the results are tested, but the timing has not been traced. In the code that was traced nothing for secrets branches, indexes, divides or
stops early on a secret, except in Argon2id and scrypt, which do so by design. Public are the verdict itself, `Ok` or `NotAuthentic`, whether a key is all zeros and so refused, and whether text and tag are one array and so refused.
Both tools are here to read, but they are written in a language that is not public yet. So this says what was done once with these compilers, and
nobody outside can repeat it today. The programs that they followed are ordinary tests, and anyone can follow those with a tool of his own.

- `tests/tools/public_constant_time.capt` follows every random byte through each instruction of `tests/constant-time`, which runs the
  ciphers, HMAC, HKDF, PBKDF2, keyed BLAKE, SHAKE256 and `Equal`, and reports every branch, address, jump and division that depends on one. So it also
  sees a branch that only one key in millions takes.
  Among what it follows are outputs of HKDF up to the longest, 16,320 bytes, a long salt for PBKDF2, a text sealed in its own array, and what is
  refused after a look at something secret: a key of zeros, and one array for text and tag.
- `tests/tools/constant_time/trace.capt` records every branch taken and every address read or written in `tests/timing`, and runs each
  operation 41 times with the same lengths and different secrets. Every run must leave the same record. It also covers
  whole boxes and files, and Argon2id and scrypt, where it must find something. So must it in a comparison that stops early.
  A branch that so few runs may never take escapes this tool. A branch on a sum above 2^130 - 5, planted in Poly1305, did so, and the first
  tool found it.
  Of a STRING or BYTES value made before a run it keeps only the length: a choice between two of the same length would not show.

**What a compiler does to a wiped stack.** Two things brought secrets back in optimized code, and each public call is built against them.
The first: the compiler makes the procedure that works a part of the one that zeros the stack, whose own variables no zeros reach. The second: a register
that holds a byte is saved among the zeros. Each call that handles a secret is now two procedures that the compiler cannot join, and the outer one holds no secret.

What the check covers: `tests/stack` calls every public procedure that takes or makes a secret, on success and for many errors, and `names.sh` there compares the list with the sources.
It says nothing about a program that ends in a trap, for then nothing is wiped, or about the registers themselves. Messages that you sign with
Ed25519 or ECDSA are not counted as secret.

**Wiping, on macOS arm64 only.** The second tool also searches the whole stack, below the live part too, for pieces of the key right after each step that loads,
expands or uses one. A copy left on purpose must be found, a wiped one not, so the optimizer has kept the wipe.
The working memory of Argon2id and scrypt must be all zero when it is freed. `tests/timing/src/TimeWipe.ob` does the same for the states: after
`Wipe`, and after the procedure that had the state has returned, every byte of it must be zero. A state left on purpose must be found.
**The stack, on macOS arm64 and Linux x86-64.** `tests/stack` looks at the stack after every single call of a public
procedure, on success and on failure: what is left must be the same whatever the secret was, and the zeros must reach as deep as the call went.
A script fails if a public procedure is missing there.
- **A weaker rule for calls that make a STRING or BYTES value.** They leave addresses of the heap, which change without any secret. Such a call runs six
  times with six secrets, and a place of 8 bytes counts only if it took four or more different values. A secret that shows in fewer rounds
  escapes. The depth is checked for these calls, too. One byte of a text, left on purpose by `SealTextWith`, is found.
- **The depth with a margin.** With the module in `tests/host/margin` in place of `Crypto.Internal.Scrub`, the same test runs with both sizes a fifth smaller, and every call must still pass.
- **No gap in the zeros, but for 4 bytes without `-O`.** Before all calls the test paints the stack twice, with two patterns, calls the zeroing alone from at least 32 places, and looks for bytes that show both
  patterns: nobody wrote them. It looks at every byte, from the first one below the caller down to 8 KiB, and to 68 where 84 are zeroed. The test checks itself, too:
  it fails if its paint does not reach the caller, or if it does not find a byte that was left out on purpose, the very first and the very last among them, or a frame that lies over the first byte on purpose. And the first byte has to lie exactly as far above a
  variable of a called procedure as with the two compilers named below: one number for each system, with and without `-O`. With any other number the test stops and says that this compiler lays out
  frames in another way. That is not a gap, but the test must be looked at before its result counts.
  Without `-O` the compiler reserves 4 bytes in every frame that it does not write. One such place remains and the test names it: on arm64 it begins 16 bytes below the caller, on x86-64
  directly below the return address. No part of a secret is written there. This check only counts these 4 bytes; what guards them is the comparison after each call, like every
  other place: no secret changes them, and a part of a key that was put there on purpose was found on both systems.
  On x86-64 the call itself writes its return address on the first 8 bytes. With `-O` one of the callers in the test calls nothing before the zeroing, so these 8 bytes are looked at, too.
- **Not judged** are the procedures in the middle of a message named above.
- **With and without `-O`** the result is the same. Without it a call goes deeper, on macOS up to 67 KB for scrypt, and the zeros reach further than that.
- What is left is compared between secrets. A value that is the same for all six is not seen.

The sizes of 10 and 84 KiB depend on how the compiler lays out the stack. Which bytes a frame leaves unwritten depends on it, too. Checked on macOS arm64 and Linux x86-64: Oberon 1.2.0+build-1 and 1.3.1+build-794, with and without `-O`.
Any other compiler needs this check again: `oberon run --member tests/stack -lSystem`, and the same with `--release`.
That is the command for macOS. On Linux build with `--crt -l c` in place of `-lSystem` and start the program.

The result holds for the code that was looked at, not for the code of another compiler. It says nothing about other processors, about instructions whose own time might vary, such as
multiplication, or about leaks through power, sound or speculation.

`tests/tools/oracle` is a program that makes the expected
values in the tests again, with OpenSSL and the C code of the BLAKE3 authors in place of this library. Its first lines tell how to run it.
`tests/tools/cuts` compares ChaCha20 and Poly1305 with OpenSSL directly: lengths up to 5000, each cut in two at every place.

## What zeroing the stack costs

About how many nanoseconds one call takes on an Apple M1 that did other work, too: the least of three runs with the zeroing and without it.

| | without | with |
|---|---|---|
| `SHA256.Hash`, 32 bytes | 940 | 1130 |
| `BLAKE3.Hash`, 32 bytes | 1670 | 1830 |
| HMAC256: `Open`, `Update`, `Finish`, 32 bytes | 1890 | 2070 |
| ChaCha20-Poly1305 in steps: `Open` and `Encrypt`, 40 bytes | 1340 | 1720 |
| `SecretBox.SealText`, 32 bytes | 4980 | 6500 |
| `SecretBox.OpenText`, 32 bytes | 12580 | 15200 |
| `Random.Bytes`, 32 bytes | 2130 | 3430 |

Most calls zero 10 KiB, which takes about 200. Those that go deeper zero 84 KiB, which takes about 1000. In slow runs all times were up to twice as long. The Linux machine needed 280 and 2900
while it was busy. The public-key calls pay the same, which is little beside their own 0.4 to 16 milliseconds in the fastest runs. It shows only in calls that
otherwise do almost nothing, such as loading a key: `X25519.ImportPrivate` takes about 210.

A program that makes many short hashes calls `Open`, `Update` and `Finish` for each of them and `Wipe` once after the last one.
That zeroes the stack once for all of them: 760 for each of 100 SHA-256 hashes of 32 bytes.
