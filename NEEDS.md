# What this library needs from Oberon

Requests to the language and the compiler, with `@oberon/crypto` as the
caller. Each says what the library does today without it, and what would
change. They are ordered by what they protect.

## secret-types

**Secret values that never steer a branch or an address.**

A type qualifier, say `SECRET INTEGER` and `SECRET BYTE`, whose values the
compiler refuses to use in an `IF`, `WHILE`, `CASE` or `REPEAT` condition,
an array index, a `DIV` or `MOD` divisor, a comparison that yields a
BOOLEAN, or a conversion to a public type, except through one named
operation (`SYSTEM.REVEAL`) that the reader can search for. Arithmetic,
`SET` operations, shifts and rotations by public counts on secrets give
secrets. A procedure parameter declared secret accepts public values.

Today every primitive is written by hand to keep that discipline: secret
choices are masks (`Words.Mask`, `Words.Select`), tags are compared by
OR-ing XORs, and loops run over public lengths. Nothing checks it. One
`IF tag[i] # expected[i] THEN RETURN FALSE END` in a later edit would leak a
MAC tag byte by byte, and only a reviewer would see it.

Two smaller parts of the same request:

- **A constant-time lowering contract.** Even with the type, the optimiser
  may turn a mask select into a branch. The request is that operations on
  secret values lower to code whose timing does not depend on them: no
  branch, no secret-indexed load, no variable-time instruction (division,
  and multiplication on targets where it varies).
- **Range checks that are not branches on secrets.** Storing a masked
  value into a BYTE (`b[i] := W.And(x, 0FFH)`) carries a range check whose
  branch is never taken but is still a branch on a secret. A checked
  low-byte conversion (`BYTE(x MOD 256)` proven in range) would remove it.

## value-barrier

**A value the optimizer may assume nothing about.**

`SYSTEM.OPAQUE(x: INTEGER): INTEGER` returns x, on every heap and in every
profile. The compiler may not fold it, move knowledge about x through it, or
drop it while its result is used. In LLVM it is an empty inline assembly with
the value as both its operand and its result.

`Words.Mask` makes a mask from a secret bit, and the mask chooses between two
values without a branch. The optimizer can see that the mask is all ones or
zero, so it may turn the choice back into a jump on the secret bit. It does:
with the 1.3.0 development compiler 3f4a01a30bbb, `-O`, x86-64, the loop of
`Field25519.Select` compiles to `testb $1` on the bit and `jne` when it is
written with `Words.Select`, and also when `Words.Select` is written with
exclusive or, `b XOR (mask AND (a XOR b))`. The form in the source today
compiles without the jump only because it loads one operand twice, which
hides the pattern. That is an accident of one compiler build, not a property.

With the barrier, `Words.Mask` returns `SYSTEM.OPAQUE` of its mask, the masks
made from a sign go through the same procedure, and every choice in the
library is covered in one place. It is smaller than the type under
[secret-types](#secret-types) and does not replace it: the type finds the
mistake in the source, the barrier keeps a correct source correct.

Until it exists, no release may claim that secret choices are free of
branches in compiled code. Ed25519 signing needs it; verifying, which has
only public inputs, does not.

## linear-records

**Records that cannot be copied and must be ended.**

A record type marked linear (or "resource"): assignment and value
parameters move it rather than copy it, the moved-from variable is dead,
and every live one must reach a named ending procedure before its scope
ends.

Today `Aead.Sealer`, `Hmac.Mac`, `Kmac.Mac`, `Poly1305.Mac`, `Hkdf.Prk`,
`Aes.Cipher` and the rest are ordinary records. `sealer2 := sealer` makes
two sealers with one counter, which repeats every nonce: the worst failure
an AEAD has. `StartSealing` wipes the `Key` it was given, so a key used
twice traps, but the copy is invisible. Linearity would give, at compile
time:

- **keys proven wiped**: the ending procedures (`EndSealing`, `Finish`,
  `Wipe`) are the only way out, and each wipes;
- **nonces proven used once**: a sealer cannot be copied, and its counter
  only goes forward, so within a program no nonce repeats;
- **one-time keys used once**: a Poly1305 state cannot fork.

Hash states are the exception that wants copying (forking a prefix is a
real use); they would stay ordinary records, or offer an explicit `Fork`.

## wipe-any-variable

**`SYSTEM.WIPE` over any variable, and over open arrays, on 1.2.0.**

`SYSTEM.WIPE` accepts a writable `ARRAY OF BYTE` of fixed length. It
refuses arrays of INTEGER and records, and on 1.2.0 it refuses an open
array parameter (1.3 admits one). So every secret the library keeps
between calls is stored as bytes (Poly1305's limbs, GHASH's key, AES's
round keys) and converted on each use, and a caller's open-array buffer
cannot be wiped by a library procedure. The request: `SYSTEM.WIPE(v)` for
any variable whose type has no pointers, open arrays included.

## wipe-with-storage

**`SYSTEM.WIPE` in programs that import Storage.**

DEFINITION.md 2.8 item 4 allows a program that imports `Storage` only the
scalar and modular parts of SYSTEM, so `SYSTEM.WIPE` is refused anywhere
in that program, this library included. A program that keeps its records
in Storage buffers cannot use `@oberon/crypto` at all.

**Argon2 is the caller that cannot be written without it.** Argon2id
(RFC 9106) fills a memory of m KiB, chosen by the caller at run time
(64 MiB and up in practice: RFC 9106 section 4 recommends 2 GiB or
64 MiB), with blocks derived from the password, and must clear it before
returning: the blocks are as good as the password to an attacker who reads
them. On 1.2.0 the only memory sized at run time is a Storage buffer, and
a Storage program cannot wipe it. A fixed array would hold Argon2 to a
number, which the library does not do. So Argon2 is not in this release
(TODO.md).

The request: admit `SYSTEM.WIPE` on fixed byte arrays, and on
Storage-owned byte buffers (`SYSTEM.WIPE(buffer.data)`), in Storage
programs, with the same guarantee it gives elsewhere: the stores are not
removed by the optimiser. The first lets a Storage program link this
library; the second also unblocks Argon2.

## frame-scrubbing

**Clearing a procedure's frame and registers on return.**

ChaCha20's sixteen state words, AES's bit planes and key-schedule words,
Poly1305's products and SHA-2's message schedule are locals. They hold key
material and stay in the stack frame, and possibly in registers, after the
call returns. A procedure marked to scrub (or every procedure that touches
a secret type) would clear its frame and the registers it used before
returning, as Kiku's CL3 does.

## ranges-and-empty-arrays

**Part of an array, and arrays of length 0, on the released compiler.**

The library takes whole arrays, so the data's length is the array's. On
1.3, `WINDOW(a, start, count)` passes part of an array. On 1.2.0 there is
no such form, and there are no arrays of length 0 (`ARRAY 0 OF BYTE` is
refused), so:

- a program with a fixed buffer and a run-time length cannot hash, seal or
  open part of it;
- an AEAD record with an empty payload can be sealed but not opened, since
  there is no array of length 0 to open it into.

The lower layers export `Part` forms (`Hash.UpdatePart`, `Hmac.StartPart`,
`ChaCha20.XorPart`, `Aes.EncryptPart`, `Poly1305.UpdatePart`,
`Ghash.UpdatePart` and the `FinishPart`s) because the library itself
compiles on 1.2.0 and must compose its layers. Releasing `WINDOW`, with
zero-length windows, would make the whole-array interface complete.

## unsigned-words

**Arithmetic and bitwise operators on UINT64.**

UINT64 has comparisons but no arithmetic, and INTEGER arithmetic traps on
overflow, so every modular operation goes through `Crypto.Words` and its
`SYSTEM.VAL` conversions: `W.Add64(W.Mul64(h0, r0), W.Mul64(h1, s4))` where
`h0 * r0 + h1 * s4` is meant. This costs readability, not safety. Wrapping
operators on UINT64 (or a wrapping integer type) would let the code read as
the standards do.

## entropy

**A source of random bytes from the operating system.**

There is none in the standard library, so the library cannot generate keys
or random nonces, and offers no `Seal` that draws its own nonce (Kiku's
`Crypto::Seal`). Keys and ivs come from the caller. A `Host.Random.Fill`
over `getrandom(2)` would let a later version offer key generation and
random-nonce sealing.
