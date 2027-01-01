# @oberon/crypto

Hashes, MACs, key derivation and authenticated encryption for Oberon-07z,
written to run in constant time, with no tables and no allocation:

- **Hashes**: SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256, SHA3-224 to
  SHA3-512, BLAKE2b and BLAKE2s (keyed too); SHAKE128, SHAKE256 and cSHAKE;
  BLAKE3 as a hash, a keyed hash and a key derivation function, with output
  of any length.
- **MACs**: HMAC over any of those hashes; KMAC128, KMAC256 and KMACXOF.
- **Key derivation**: HKDF over any of those hashes.
- **Authenticated encryption**: ChaCha20-Poly1305, XChaCha20-Poly1305,
  AES-128-GCM and AES-256-GCM.

Every primitive passes its published vectors: NIST CAVP, the SP 800-185
samples, the RFCs, the BLAKE2 known answers, the BLAKE3 test vectors and
Project Wycheproof.

## Seal and open records

Use `Crypto.Aead` to encrypt. It holds the key and the nonce sequence
together, so a nonce never repeats:

```oberon
(* SPDX-FileCopyrightText: Copyright (C) Alexander R. Croft *)
(* SPDX-License-Identifier: MIT *)
MODULE Main;
IMPORT SYSTEM, C := IO.Console, Text, Aead := Crypto.Aead;

CONST
  Message = "attack at dawn"::bytes;
  Header = "to: hq"::bytes;

PROCEDURE main(): INTEGER;
VAR secret: ARRAY 32 OF BYTE; iv: ARRAY 12 OF BYTE;
  key: Aead.Key; sealer: Aead.Sealer; opener: Aead.Opener;
  record: ARRAY 14 + Aead.Overhead OF BYTE; payload: ARRAY 14 OF BYTE;
  i, sent, status: INTEGER;
BEGIN
  (* In a program, the secret comes from a key exchange or a KDF. *)
  FOR i := 0 TO 31 DO secret[i] := i END;
  FOR i := 0 TO 11 DO iv[i] := 0 END;

  Aead.SetKey(key, Aead.ChaCha20Poly1305, secret);
  Aead.StartSealing(sealer, key, iv);              (* the key moves in *)
  Aead.Seal(sealer, Message, Header, record);
  Aead.EndSealing(sealer);
  status := C.PrintLine("sealed " + Text.FromInt(LEN(record)) + " bytes");

  Aead.SetKey(key, Aead.ChaCha20Poly1305, secret);
  Aead.StartOpening(opener, key, iv);
  record[0] := (record[0] + 1) MOD 256;            (* a changed byte *)
  IF ~Aead.Open(opener, record, Header, payload) THEN
    status := C.PrintLine("refused a changed record")
  END;
  record[0] := (record[0] + 255) MOD 256;          (* changed back *)
  IF Aead.Open(opener, record, Header, payload) THEN
    status := C.Print("opened: ");
    status := C.WriteSome(C.Stdout, payload, 0, LEN(payload), sent);
    status := C.PrintLine("")
  ELSE
    status := C.PrintLine("could not open the record")
  END;
  Aead.EndOpening(opener);
  SYSTEM.WIPE(secret)                              (* SetKey copied it *)
  RETURN 0
END main;

END Main.
```

It prints:

```text
sealed 30 bytes
refused a changed record
opened: attack at dawn
```

Record *i*'s nonce is the iv with *i* XORed into its last 8 bytes, as TLS 1.3
does. Records open in the order they were sealed. A refused record leaves the
payload all zeros and the opener where it was, so a forgery cannot push it out
of step. A sealed record is the ciphertext and then a 16-byte tag
(`Aead.Overhead`), so `record` must be exactly `LEN(payload) + Aead.Overhead`
bytes.

## Hash, authenticate, derive

```oberon
H.Digest(H.Sha256, data, digest);                 (* digest: ARRAY 32 OF BYTE *)

H.Start(s, H.Blake2b); H.Update(s, part1); H.Update(s, part2); H.Finish(s, digest64);

Hmac.Tag(H.Sha256, key, message, tag);           (* tag: ARRAY 32 OF BYTE *)
IF Hmac.Verify(H.Sha256, key, message, received) THEN ... END

Hkdf.Derive(H.Sha256, salt, shared, info, okm);   (* fills all of okm *)

Shake.Digest(Shake.Shake256, data, out);          (* any length of out *)
Kmac.Tag(Kmac.Kmac256, key, customization, message, tag32);

Blake3.Digest(data, out);                         (* any length of out *)
Blake3.DigestKeyed(key32, message, tag);          (* compare with Bytes.Equal *)
Blake3.Derive("example.com 2026-01-31 12:00:00 session key"::bytes, secret, subkey);
```

Here `H` is `Crypto.Hash`, `Hmac` is `Crypto.Hmac`, `Hkdf` is `Crypto.Hkdf`,
`Shake` is `Crypto.Shake`, `Kmac` is `Crypto.Kmac` and `Blake3` is
`Crypto.Blake3`. Output arrays have
exactly the size asked for: a digest array that is not `H.Size(alg)` bytes
traps. Verify takes the same time wherever the tags differ. An empty tag, or
one longer than the MAC gives, traps.

## What the compiler does not check

These matter for any cryptographic code in Oberon today. The library does
what it can at run time; the rest is yours.

- **Secrets can steer branches and addresses.** Every primitive here is
  written to run in constant time: its branches and array indexes depend
  only on lengths, counters and the algorithm, never on a key, a message
  byte or a tag. The compiler neither checks that nor promises to keep it
  when optimising. Code you write around the library is not checked either:
  compare tags with `Verify`, `FinishVerify` or `Bytes.Equal`, never with a
  loop that stops at the first difference.
- **Keys can be copied.** Assigning a `Key`, `Sealer`, `Opener`, `Hmac.Mac`,
  `Kmac.Mac`, `Poly1305.Mac` or any other state copies the key inside it.
  A copied sealer repeats nonces, which breaks the encryption. A copied
  Poly1305 state can authenticate two messages under one key, which breaks
  the MAC. Do not copy them. (Forking a hash or HMAC state on purpose is
  safe; finish or wipe both copies.)
- **Keys are not known to be wiped.** `Finish`, `EndSealing`, `EndOpening`
  and the `Wipe` procedures clear the state they own with `SYSTEM.WIPE`.
  Nothing makes you call them, and nothing clears the copies a program made.
  Working values in local variables, the words of a ChaCha20 block or AES's
  planes, stay in the stack frame after a call returns.
- **Nonces are not known to be used once.** The sealers in `Crypto.Aead`
  never repeat a nonce within one sequence. Across processes or restarts
  that is the protocol's job. The `Crypto.Hazmat` modules take the nonce
  from you and cannot check it.

## Ranges and empty texts

Every procedure takes whole arrays, and the length of an array is the length
of the data. Pass part of an array, or an empty one, with `WINDOW(a, start,
count)`. The `Part` procedures of the lower
layers (`Hash.UpdatePart`, `Hmac.StartPart`, `ChaCha20.XorPart` and the
rest) take a start and a count; the higher layers use them.

## Modules

Start at the top of this list, and go lower only when a protocol requires
it.

| Module | For |
|---|---|
| `Crypto.Aead` | Sealing and opening a sequence of records |
| `Crypto.Hash` | Every hash: SHA-2, SHA-3, BLAKE2 |
| `Crypto.Shake` | SHAKE and cSHAKE |
| `Crypto.Blake3` | BLAKE3: hash, keyed hash, key derivation |
| `Crypto.Hmac`, `Crypto.Kmac` | MACs |
| `Crypto.Hkdf` | Key derivation |
| `Crypto.Hazmat.*` | Constructions with your own nonces: ChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305, AES, GHASH, AES-GCM; the field, scalars and group of edwards25519 |
| `Crypto.Sha2`, `Crypto.Keccak`, `Crypto.Blake2` | Compression functions and the sponge, under `Crypto.Hash` |
| `Crypto.Words`, `Crypto.Bytes` | Modular word operations and byte order |

Each procedure and type has a comment: `oberon doc` shows them.

### Crypto.Aead

`ChaCha20Poly1305`, `XChaCha20Poly1305`, `Aes128Gcm`, `Aes256Gcm`;
`Overhead`; types `Key`, `Sealer`, `Opener`; `KeySize`, `NonceSize`,
`SetKey`, `WipeKey`, `StartSealing`, `Seal`, `Sealed`, `EndSealing`,
`StartOpening`, `Open`, `Opened`, `EndOpening`.

### Crypto.Hash

`Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512t256`, `Sha3x224`,
`Sha3x256`, `Sha3x384`, `Sha3x512`, `Blake2b`, `Blake2s`; `MaxSize`,
`MaxBlock`; type `State`; `Valid`, `Size`, `BlockSize`, `DigestSize`,
`Start`, `StartKeyed` (BLAKE2 with a key and any digest size), `Update`,
`UpdatePart`, `Finish`, `FinishPart`, `Digest`, `Wipe`. Assigning a `State`
forks it: both continue alone.

### Crypto.Shake

`Shake128`, `Shake256`; type `Xof`; `Start`, `StartCustom` (cSHAKE's N and
S), `Absorb`, `Squeeze`, `Wipe`, `Digest`, `DigestCustom`, and `Adopt`
(how KMACXOF hands over its sponge). Squeezing 10 bytes and then 20 gives
the same 30 bytes as squeezing 30.

### Crypto.Blake3

`KeySize`, `Size`; type `State`; `Start`, `StartKeyed`, `StartDerive`,
`Update`, `Squeeze`, `Finish` (the next output, then the state is wiped),
`Wipe`, `Digest`, `DigestKeyed`, `Derive`. Squeezing 10 bytes and then 20
gives the same 30 bytes as squeezing 30. The context of a derivation is a
constant of your program, unique to the application and the purpose, never a
secret or anything received. Assigning a `State` forks it.

### Crypto.Hmac

Type `Mac`; `Start`, `StartPart`, `Size`, `Update`, `UpdatePart`, `Finish`,
`FinishPart`, `FinishVerify`, `Wipe`, `Tag`, `Verify`.

### Crypto.Kmac

`Kmac128`, `Kmac256`; type `Mac`; `Start`, `Update`, `Finish` (the tag's
length is part of what is authenticated), `FinishXof` (KMACXOF, into a
`Shake.Xof`), `FinishVerify`, `Wipe`, `Tag`, `Verify`.

### Crypto.Hkdf

`MaxBlocks` (255); type `Prk`; `Extract`, `FromKey`, `Expand`, `Wipe`,
`Derive`.

### Crypto.Hazmat

These take your nonce. A nonce used twice under one key gives away the
plaintexts and lets anyone forge.

- `ChaCha20`: `KeySize`, `NonceSize`, `BlockSize`, `Blocks`; `Block`,
  `Xor`, `XorPart`, `HChaCha20`.
- `Poly1305`: `KeySize`, `TagSize`; type `Mac`; `Start`, `Update`,
  `UpdatePart`, `Finish`, `FinishPart`, `Wipe`, `Tag`. One key, one message.
- `ChaCha20Poly1305` and `XChaCha20Poly1305`: `KeySize`, `NonceSize`,
  `Overhead`, `MaxText`; `Seal`, `Open`.
- `Aes`: `BlockSize`; type `Cipher`; `Start`, `Encrypt`, `EncryptPart`,
  `Wipe`. Encryption only, bitsliced, no tables.
- `Ghash`: `BlockSize`; type `Mac`; `Start`, `Update`, `UpdatePart`,
  `PadToBlock`, `Finish`, `FinishPart`, `Wipe`.
- `AesGcm`: `NonceSize`, `Overhead`, `MaxText`; `Seal`, `Open`, `SealWith`,
  `OpenWith` (under a key already expanded).

The arithmetic under Ed25519 takes no nonce. It is not a signature scheme.

- `Field25519`: `Size`; type `Element`; `Load`, `Store`, `Small`, `Canonical`,
  `Add`, `Subtract`, `Negate`, `Multiply`, `Square`, `Invert`,
  `SquareRootRatio`, `IsZero`, `Equal`, `IsNegative`, `Select`, `Swap`, `Wipe`.
- `Scalar25519`: `Size`, `WideSize`; type `Scalar`; `Reduce`, `Canonical`,
  `Decode`, `Store`, `MultiplyAdd`, `Wipe`.
- `Edwards25519`: `Size`; type `Point`; `Identity`, `Base`, `Add`, `Double`,
  `Negate`, `MultiplyByCofactor`, `Multiply`, `MultiplyBase`,
  `DoubleMultiplyPublic` (public inputs only), `Equal`, `IsIdentity`,
  `IsSmallOrder`, `Encode`, `Decode`, `Wipe`.

`Open` checks the tag before it writes any plaintext. On a mismatch it
returns FALSE and leaves the plaintext all zeros. Input shorter than a tag
returns FALSE and leaves the plaintext alone.

### Crypto.Sha2, Crypto.Keccak, Crypto.Blake2

`Sha2`: `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512t256`; `Start`,
`Compress256`, `Compress512`. `Keccak`: `Width`, `Rounds`; type `Sponge`;
`Permute`, `Start`, `Rate`, `AbsorbByte`, `Absorb`, `Pad`, `Squeeze`,
`Wipe`, and SP 800-185's `AbsorbLeftEncoded`, `AbsorbRightEncoded`,
`AbsorbEncodedString`, `AbsorbBytepadStart`, `FillBlock`. `Blake2`:
`MaxSize2b`, `MaxSize2s`, `Block2b`, `Block2s`; `Start2b`, `Start2s`,
`Compress2b`, `Compress2s`.

### Crypto.Words, Crypto.Bytes

`Words` (on INTEGER, modulo 2^32 or 2^64, never trapping): `Max32`, `Add32`,
`Sub32`, `Rol32`, `Ror32`, `Shl32`, `Shr32`, `Not32`, `Add64`, `Sub64`,
`Mul64`, `MulHi64`, `Rol64`, `Ror64`, `Shl64`, `Shr64`, `Xor`, `And`, `Or`,
`AndNot`, `Not64`, `Mask`, `Select`, `Below`, `IsZero`. `Bytes`:
`LoadLe32`, `LoadBe32`, `LoadLe64`, `LoadBe64`, `StoreLe32`, `StoreBe32`,
`StoreLe64`, `StoreBe64`, `Equal` (constant time), `Copy`.

## Getting started

You need Oberon 1.3.0 or later. The commands below use a Unix shell. Gritpack
shows you the [Oberon](https://oberonlang.org) compiler licence and asks you
to accept it.

```sh
curl -fsSL https://get.gritpack.org/install/gritpack | sh
export PATH="$HOME/.frogfish/gritpack/bin:$PATH"
gritpack install oberon
oberon new secrets
cd secrets
gritpack add @oberon/crypto '=0.1.0'
gritpack add @oberon/stdlib '=1.0.0'
```

Put the program at the top of this page in `src/main.ob` and run it with
`oberon run`.

## Running the tests

With Oberon installed as above:

```sh
git clone https://github.com/frogfishio/oberon-crypto
cd oberon-crypto
gritpack sync
oberon run --member @oberon/crypto-client
oberon run --member @oberon/crypto-client -O
oberon run --member @oberon/crypto-client --heap=native
```

Each prints `N checks passed` and exits 0. The tests are generated from the
published vectors in `tests/vectors` by `python3 -I tests/model/emit.py`,
which checks every value against Python's `hashlib` and `hmac` or the
`cryptography` package first; `--check` says whether the generated modules
are current. Two models in Captain, which share no method with the library,
make the rest: `tests/model/blake3.capt` from the BLAKE3 test vectors, and
`tests/model/curve25519.capt`, which first checks itself against RFC 8032 7.1.

## Learn more

[LIMITS.md](LIMITS.md) gives every fixed size and the standard behind it.
FIPS 180-4, FIPS 197, FIPS 202, SP 800-38D, SP 800-185, RFC 2104, RFC 5869,
RFC 7693, RFC 8032, RFC 8439, the BLAKE3 specification and draft-irtf-cfrg-xchacha define the algorithms.

## Licence

[MIT](LICENSE). Copyright (c) 2026 Alexander R. Croft. Published by Frogfish LLC.
Test vectors from NIST, the IETF, the BLAKE2 authors and Project Wycheproof
are credited in THIRD-PARTY-NOTICES.
