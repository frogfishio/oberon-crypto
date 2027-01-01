# How it is checked

Version 1.0.0 was tested on macOS arm64 and Linux x86-64 with Oberon 1.2.0+build-1 and 1.3.1+build-794, in debug and optimized builds, with and without a heap. Version 1.1.0 needs Oberon
1.4.2 or newer. Its tests ran on macOS arm64 with 1.4.4+build-1007, and before that with 1.4.3+build-935, and on Linux x86-64 with 1.4.3, in debug and optimized builds, with and without a heap. Two ran on macOS alone: `tests/stack`, and `tests/huge`, which asks for 256 GiB of addresses. Neither Windows nor 1.4.2 itself has been tried.

**Results.** Against OpenSSL 4.1.0 and the C code of the BLAKE3 authors: every length
around the block limits, every two-part split, published examples, Poly1305 around its modulus and where each single carry matters, and AES-GCM with nonces
of 1 to 128 bytes and a block counter that wraps. The chunked format also against the Rust crate age 0.11.5. XChaCha20 has
no second implementation here. `tests/seal-key` checks its key step with the published example of the draft, 2.2.1: XChaCha20-Poly1305 must give the same text and tag as
ChaCha20-Poly1305 with the published second key. X25519MLKEM768 has no published example as a whole. `tests/public-hybrid` puts it together from its two parts by hand.

**Refusals.** Every one-bit change of tag, text, nonce, key and associated data of a short message, every cut, wrong
key lengths, closed states, parts of an array that do not start at its first byte, and a random source that fails at each call, with any status but 0, after it has written some of the bytes.
`tests/random-script/draws.txt` lists each procedure in `src` that asks another module for random bytes, directly or through others, and what tests its refusal. `tests/draws.sh` works out the same list from `src`,
so a new one without a test is noticed, whoever it asks and however its IMPORT is written. It also refuses any `EXTERN` in `src`, and any module of `Host` but `Host.Random`.

**Tests that run.** The tests of BLAKE2b and BLAKE2s with whole digests were written for 1.0.0 and no program called them: only those in `tests/modes` ran. They run now, and pass. `tests/used.sh` checks that
every module and every procedure of the test programs is used.

**Procedures that are called.** `tests/called.sh` checks that a test program calls every public procedure, also one that only hands its call on. `tests/calls` has those that no other test needed.

**Used variables.** `tests/wiped` fills each kind of key and state with a pattern, wipes it, and looks at every byte. `tests/anew` makes each in a variable that is full of a pattern, and in a new one: both
must give the same. `tests/wiped.sh` sees to it that no procedure that wipes is missing.

**Limits.** `tests/limits` compares every exported constant with a number of its own, for a test that takes a limit from the library passes whatever the limit is. `tests/limits.sh` sees to it that none is missing.

**One text under several names.** HMAC256, HMAC384 and HMAC512 are the same but for the number, and so are the hashes, and SHAKE128 and SHAKE256. `tests/alike.sh` checks that they stay so, but for the lines
in `tests/alike.txt`: a repair in one that misses the others is noticed.

**One array for input and output.** `tests/overlap` calls every public procedure where one array can be both twice, once with an array of its own for the result and
once with an input as the result. Both must give the same, or the call must refuse and change nothing.

**Constant time is not confirmed.** The code is written so that nothing for secrets branches, indexes, divides or
stops early on a secret, except in Argon2id and scrypt, which do so by design. Public are the verdict itself, `Ok` or `NotAuthentic`, whether a key is all zeros and so refused, and whether text and tag are one array and so refused.
Two tools once followed the optimized machine code. The programs that they followed had C code in them, so what they found does not count any more. The
check has to be done again, with programs that are Oberon alone. Until then take the timing as open, on every system.

**What a compiler can do to a wiped stack.** Each public call is built against two things.
The first: the compiler makes the procedure that works a part of the one that zeros the stack, whose own variables no zeros reach. The second: a register
that holds a byte is saved among the zeros. So each call that handles a secret is two procedures that the compiler should not join, and the outer one holds no secret.

**That a wipe stays in the compiled code is confirmed only where the language promises it.** Arrays of bytes are wiped with `SYSTEM.WIPE`, and the language
promises that these writes stay. Numbers in states and round keys, and the working memory of Argon2id and scrypt, are set to zero in other ways, which a compiler could leave out.
A tool once looked at all of these, but its recorder is written in C, so what it found does not count any more. The check has to be done again with programs
that are Oberon alone. Until then take it as open.

**What is left on the stack was looked at on macOS arm64 with 1.4.3+build-935 and with 1.4.4+build-1007**, without and with `--release`, and no secret was found below the caller. After a call that handles a
secret, the library writes zeros over the stack that it used, 10 or 84 KiB. Whether they reach all of it depends on how the compiler lays out its frames, so this holds for these two compilers and
this system only.

`tests/stack` does it. Its program is Oberon alone and nothing is loaded into it. It calls every public procedure that takes or makes a secret, then an empty procedure, `Look.Stop`. Apple's debugger
lldb stops it at the first instruction of that one and copies 160 KiB below the caller to a file. A call on arm64 writes nothing to the stack, so the stop
destroys no byte of it. lldb gets plain commands only: a breakpoint of the processor, reading registers and memory, and going on. It sets breakpoints of its own in the loader of macOS, and none of
those in the program. A Captain program, `look.capt`, writes the commands and compares the copies.

Six processes do the same steps with other secrets: zeros, ones and four random ones. A byte below the caller that is not the same in all six is a finding, a single one too. Not counted are addresses on the
heap, and what the program prints as public: signatures, ciphertexts and the like.

- **The control.** An Oberon procedure leaves 32, 8 or 1 bytes of the secret on purpose, at 12 places from 65 to 154000 bytes below the caller. All are found, each in its place. After a step that
  calls nothing no byte differs.
- **What is there instead.** The first 10240 bytes are zero but for at most 227 without `--release` and 153 with it, from there to 86016 but for 85 and 16. Those are the same for every secret: addresses and sizes in the
  frames that write the zeros. More than 300, 240 and 200 count as a finding, which notices a call that zeros nothing and left no secret by chance.
- **Whether the zeros have gaps.** Part 29 paints the stack and looks which bytes `Scrub.Stack` and `Scrub.Deep` do not write. With `--release` there are none. Without it there are 4, the bytes 17 to 20 below the caller,
  and no call has left a secret there.
- **Registers that the zeros could save.** The procedure that starts the zeros must hold no secret in a register that a called one saves. Three more processes look at `x19` to `x28` and `v8` to
  `v15` there, and none does. Now and then the processor reports a breakpoint a second time when the program goes on from it. Such a stop must have the registers of the one before, and is taken
  out. At `Look.Stop` only the place is compared, not the registers. Much more seldom the trap of a single step of lldb comes late, somewhere in the program. Then, and after either in a run that makes copies, the run is done again. Any other stop is a failure.
- **With a fifth less zeros**, `tests/host/margin`, every call still passes.
- **Whether the zeros beside an assignment are needed.** In a copy whose `Scrub` writes no zeros, the call of `SYSTEM.FILL` behind `s := empty` in `Internal/BLAKE2b.ob` was taken away. With `--release`
  the state of the last hash of Argon2id is then found below the caller, and with the call it is not. So the compiler does drop such an assignment, and the look sees it.
- **Planted faults.** All 21 faults that the test for 1.0.0 had to catch are caught. Two of them, `stack-register` and `stack-form`, leave nothing on the stack with this compiler, because the zeros do not
  save the register that holds the byte. They are found by the look at the registers, not in the copies.
- **Nothing forgotten.** `names.sh` compares the calls with the public procedures under `src`, and names those that are left out on purpose, with the reason.

**In the middle of a message** `Open`, `Update` and `Finish` of the hashes, and `Update` of HMAC, leave bytes that depend on the message, as the README says. `Wipe`, and `Finish` of HMAC, zero them.

**What remains open:**

- Linux, Windows, x86-64 and every other compiler. Nothing of this has been looked at there.
- Registers after a call. Many calls leave values in them that depend on a secret, mostly in the vector registers `v2` to `v7` and `v16` to `v19`, in `x1` to `x6`, and with `--release` in `x6` to `x17` as well. Nothing clears them. The
  test prints them, and does not count them.
- A program that ends in a trap, for then nothing is zeroed.
- Every length and every path. Each procedure was called with a few inputs, and with a refusal where it has one.
- A byte that depends on a secret but is the same in all six processes.

To run it, build and then look in parts, of a few minutes each. `STDLIB` is a folder with the source of `@oberon/stdlib`:

```sh
sh tests/stack/build.sh STDLIB WORK
sh tests/stack/look.sh WORK/release WORK/0 0 5
```

The other parts are `6 12`, `13 15`, `16 19`, `20 21`, `22 23`, `24 25`, `26 26`, `27 27` and `29 29`. `names.sh` and `faults.sh` say how to call them.

The test for 1.0.0 painted and copied the stack with `memset`, `memmove` and `memchr` of the C library, so what it found does not count. Oberon alone cannot look there: each access through `SYSTEM` is
checked, and an address holds only until the procedure that took it returns.

Nothing is known about instructions whose own time might vary, such as multiplication, or about leaks through power, sound or speculation.

**Where the expected values come from.** Version 1.0.0 had three programs that linked OpenSSL: `tests/tools/oracle` made the expected values in the tests again, with the C code of the BLAKE3 authors for BLAKE3,
`tests/tools/cuts` compared ChaCha20 and Poly1305 at every cut, and `tests/tools/live` ML-KEM in both directions. They are gone, because no Oberon program here links code in another language any more. The values stayed as they were, and
comments in the tests still name these programs: look for them at the tag `v1.0.0`. One way to compare remains: `tests/tools/public_curves.capt` asks the `openssl`
command, a program of its own, for ECDH and signing with ECDSA. The comparison of ML-KEM-768 with CryptoKit was made for 1.0.0. Its two programs are gone as well. One of them, in Swift, also answered questions on X25519, Ed25519, ECDSA and RSA. So no comparison with CryptoKit can be made again with what is here.

## What zeroing the stack costs

Most calls zero 10 KiB, and those that go deeper zero 84 KiB. That takes the same time for a short message as for a long one, so it shows most in calls that
otherwise do almost nothing, such as loading a key.

A program that makes many short hashes calls `Open`, `Update` and `Finish` for each of them and `Wipe` once after the last one.
That zeroes the stack once for all of them.
