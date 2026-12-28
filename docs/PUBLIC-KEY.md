# Public keys and signatures

Sign with Ed25519 or with ECDSA on P-256, check signatures of Ed25519, ECDSA and RSA, and agree on a secret with X25519, ECDH, ML-KEM-768 or X25519MLKEM768.

It is tested against OpenSSL and Apple CryptoKit. The optimized machine code that handles secrets is followed for branches,
addresses and divisions that depend on them. See [What was checked](#what-was-checked) and
[How it is checked](../README.md#how-it-is-checked).

```oberon
MODULE Main;
(* Sign a message, and let someone who has only the public key check it. *)
IMPORT Crypto, Crypto.Ed25519, IO, IO.Console;

PROCEDURE main(): INTEGER;
VAR key: Ed25519.PrivateKey; public: Ed25519.PublicKey; signature: BYTES; status: INTEGER;
BEGIN
  status := Ed25519.Generate(key);
  IF status = Ed25519.Ok THEN status := Ed25519.PublicOf(key, public) END;
  IF status = Ed25519.Ok THEN status := Ed25519.SignText(key, "Pay Ada 5 coins", signature) END;
  Ed25519.Wipe(key);

  IF status = Ed25519.Ok THEN status := Ed25519.VerifyText(public, "Pay Ada 5 coins", signature) END;
  ASSERT(Console.PrintLine("The message: " + Crypto.Describe(status)) = IO.Ok);
  IF status = Ed25519.Ok THEN
    ASSERT(Ed25519.VerifyText(public, "Pay Ada 9 coins", signature) = Ed25519.NotAuthentic);
    ASSERT(Console.PrintLine("A forged one: " + Crypto.Describe(Ed25519.NotAuthentic)) = IO.Ok)
  END;
  RETURN status
END main;
END Main.
```

This program is [examples/signatures/Main.ob](../examples/signatures/Main.ob).

## Choose a module

| Module | Use |
|---|---|
| `Crypto.Ed25519` | Sign and verify. The choice for anything new |
| `Crypto.ECDSA` | Verify what others signed on P-256 or P-384, and sign on P-256 for those who ask for it |
| `Crypto.RSA` | Verify what others signed with RSA. It neither signs nor decrypts |
| `Crypto.Keys` | Read and write key files, PEM and DER |
| `Crypto.X25519` | Two sides agree on a secret over an open line. The choice for anything new |
| `Crypto.ECDH` | The same on P-256 or P-384, for protocols that ask for it |
| `Crypto.MLKEM768` | The same with ML-KEM-768, which is made to withstand quantum computers |
| `Crypto.X25519MLKEM768` | X25519 and ML-KEM-768 at once, for TLS 1.3 |

Keys are typed records. A private key does not fit where a public one belongs, nor an Ed25519 key where an X25519
one does: the program does not compile. A key that was never set, or that was wiped, is refused with
`InvalidKey`. Assigning a private key copies it, and each copy needs its own `Wipe`.

## Ed25519

```oberon
TYPE PrivateKey*; PublicKey*;
PROCEDURE Generate*(VAR key: PrivateKey): INTEGER;
PROCEDURE PublicOf*(key: PrivateKey; VAR public: PublicKey): INTEGER;
PROCEDURE SignText*(key: PrivateKey; text: STRING; VAR signature: BYTES): INTEGER;
PROCEDURE VerifyText*(key: PublicKey; text: STRING; signature: BYTES): INTEGER;
PROCEDURE Wipe*(VAR key: PrivateKey);
PROCEDURE ImportPublic*(data: BYTES; VAR key: PublicKey): INTEGER;
PROCEDURE ExportPublic*(key: PublicKey; VAR data: BYTES): INTEGER;
PROCEDURE ImportPrivate*(data: ARRAY OF BYTE; VAR key: PrivateKey): INTEGER;
PROCEDURE ExportPrivate*(key: PrivateKey; VAR data: ARRAY OF BYTE): INTEGER;
```

- `SignBytes` and `VerifyBytes` take a BYTES message, `Sign` and `Verify` a whole byte array.
  `SignSource` and `VerifySource` read a message in blocks, for example a large file.
- A signature is 64 bytes, a public key 32. The private key is the 32-byte seed of RFC 8032. It stays in
  an array, because a BYTES value cannot be wiped.
- Signing uses the public key inside the private one. There is no way to pass another, which would give the
  private key away.
- Signing reads the message twice. If a source gives other bytes the second time, the result is `Changed` and no signature.
- This is plain Ed25519. The variants Ed25519ph and Ed25519ctx are not supported.

**What is accepted.** `Verify` gives `Ok` only if all of this holds:

1. The public key is the canonical encoding of a point on the curve, and the point is not of low order.
   `ImportPublic` checks this already. Otherwise the status is `InvalidKey`.
2. The signature has 64 bytes, and its second half S is below the group order.
3. S·B - k·A, without a cofactor, encodes to exactly the first 32 bytes of the signature, and is not of low order.

OpenSSL 4.1.0 and CryptoKit differ in these cases only, among the 34 in the tests:

| Case | Here | OpenSSL | CryptoKit |
|---|---|---|---|
| Public key of low order, so that anyone can sign | refused | accepted | accepted |
| The same key in a spelling that is not canonical | refused | accepted | refused |
| R is the neutral point, which only the key's owner can make | refused | accepted | accepted |

A key with an added part of low order is accepted by all three, for the messages where that part cancels.

## ECDSA

```oberon
CONST P256*; P384*; DER*; Fixed*;
PROCEDURE ImportPublic*(data: BYTES; VAR key: PublicKey): INTEGER;
PROCEDURE ExportPublic*(key: PublicKey; VAR data: BYTES): INTEGER;
PROCEDURE CurveOf*(key: PublicKey): INTEGER;
PROCEDURE VerifyText*(key: PublicKey; text: STRING; signature: BYTES; format: INTEGER): INTEGER;
PROCEDURE VerifyDigest*(key: PublicKey; digest: ARRAY OF BYTE; signature: BYTES; format: INTEGER): INTEGER;
```

- Also `VerifyBytes` and `Verify`, as above.
- `format` is `DER`, as OpenSSL and certificates write signatures, or `Fixed`, r and s side by side, as in JSON Web
  Tokens. It is never guessed.
- The curve decides the hash: SHA-256 on P-256 and SHA-384 on P-384. For the other pairs, and for a message
  hashed in pieces, make the digest and call `VerifyDigest`. It takes 32 bytes (SHA-256), 48 (SHA-384) or 64 (SHA-512).
  Any other length, such as the 20 of SHA-1, is `InvalidRange`. Never take a digest from the sender.
- A public key is an uncompressed point, 65 or 97 bytes beginning with 4. Compressed points are refused.
- r and s must be from 1 through the order less 1. DER must be the one strict spelling. OpenSSL gave the same
  answer on every DER case in the tests.
- As the standard has it, a valid (r, s) makes (r, -s) valid too. So do not use a signature as a unique name.

### Signing on P-256

```oberon
TYPE PrivateKey*;
PROCEDURE Generate*(curve: INTEGER; VAR key: PrivateKey): INTEGER;
PROCEDURE PublicOf*(key: PrivateKey; VAR public: PublicKey): INTEGER;
PROCEDURE SignText*(key: PrivateKey; text: STRING; format: INTEGER; VAR signature: BYTES): INTEGER;
PROCEDURE SignDigest*(key: PrivateKey; digest: ARRAY OF BYTE; format: INTEGER; VAR signature: BYTES): INTEGER;
PROCEDURE Wipe*(VAR key: PrivateKey);
```

- `Generate(ECDSA.P256, key)` makes a key. P384 gives `Unsupported`: this version only checks signatures on P-384.
- For partners who ask for ES256. For anything new use Ed25519.
- Also `SignBytes`, `Sign` for a whole array, `ImportPrivate` and `ExportPrivate`. The hash is SHA-256, so `SignDigest` takes 32 bytes.
- A private key is a number of 32 bytes, the highest first, from 1 through the group order less 1. Anything else is `InvalidKey`.
- The nonce, which would give the key away if it were ever guessed or used twice, comes from the key and the digest as in RFC 6979. The same
  call gives the same signature. No random source is needed, except to make the key.

## RSA

```oberon
CONST RS256*; RS384*; RS512*; PS256*; PS384*; PS512*;
PROCEDURE ImportPublic*(modulus, exponent: BYTES; VAR key: PublicKey): INTEGER;
PROCEDURE BitsOf*(key: PublicKey): INTEGER;
PROCEDURE VerifyText*(key: PublicKey; text: STRING; signature: BYTES; scheme: INTEGER): INTEGER;
PROCEDURE VerifyDigest*(key: PublicKey; digest: ARRAY OF BYTE; signature: BYTES; scheme: INTEGER): INTEGER;
```

- Also `VerifyBytes` and `Verify`, as above.
- `scheme` has the names of JSON Web Tokens. `RS256` is PKCS #1 v1.5 with SHA-256, as in most certificates. `PS256` is PSS
  with SHA-256 for the message and the mask, and a salt as long as the digest, as in TLS 1.3. Take the scheme from
  what you expect, never from the message.
- `VerifyDigest` needs a digest of just the length that the scheme's hash has, otherwise the status is `InvalidRange`.
- The modulus is odd with 2048 to 8192 bits, the exponent odd from 65537 through 2^32 - 1. Anything else is
  `InvalidKey`. So is the exponent 3, which some old keys have. Whether the modulus is a product of two primes is not checked.
- The signature must be as long as the modulus and less than it. The library makes the whole padded block itself and
  compares every byte. It never searches a padding. In a PSS block the salt has a fixed place, and only it is taken from there.
- A PSS salt of another length is refused. `openssl pkeyutl` and `dgst` make the longest one unless told `rsa_pss_saltlen:digest`.
- In PKCS #1 v1.5 the hash's name must have its NULL parameter, as RFC 8017 says signers write it.

OpenSSL 4.1.0, set to a salt of that length, gave the same answer in 206 of 207 hand-made cases. It accepts a PSS signature whose first byte is 0
and was left out. RFC 8017 and this library do not.

## X25519

```oberon
TYPE Secret* = ARRAY 32 OF BYTE;
PROCEDURE Generate*(VAR key: PrivateKey): INTEGER;
PROCEDURE PublicOf*(key: PrivateKey; VAR public: PublicKey): INTEGER;
PROCEDURE Agree*(key: PrivateKey; peer: PublicKey; VAR secret: Secret): INTEGER;
PROCEDURE WipeSecret*(VAR secret: Secret);
```

- Also `Wipe`, `ImportPublic`, `ExportPublic`, `ImportPrivate` and `ExportPrivate`.
- Do not use the secret as a key. Derive one with `HKDF.SHA256(secret, salt, info, key)` from `Crypto.HKDF`,
  with both public keys in `info`.
- X25519 does not tell who the peer is. Sign the public keys, or compare them another way.
- `Agree` gives `InvalidKey` for the public keys that lead to the same all-zero secret for everyone.

## ECDH

```oberon
CONST P256*; P384*;
TYPE Secret256* = ARRAY 32 OF BYTE; Secret384* = ARRAY 48 OF BYTE;
PROCEDURE Generate*(curve: INTEGER; VAR key: PrivateKey): INTEGER;
PROCEDURE PublicOf*(key: PrivateKey; VAR public: PublicKey): INTEGER;
PROCEDURE Agree*(key: PrivateKey; peer: PublicKey; VAR secret: ARRAY OF BYTE): INTEGER;
PROCEDURE WipeSecret*(VAR secret: ARRAY OF BYTE);
```

- For protocols that ask for P-256 or P-384. For anything new use X25519.
- Also `Wipe`, `CurveOf`, `ImportPublic`, `ExportPublic`, `ImportPrivate` and `ExportPrivate`.
- A public key is an uncompressed point, 65 or 97 bytes beginning with 4. `ImportPublic` refuses with `InvalidKey` every other form, a coordinate that is
  not below the prime of the field, and a point that is not on the curve. `Agree` checks the point once more.
- The secret is the x coordinate, as in TLS and SP 800-56A. Its array has the length of the curve, otherwise the status is `InvalidRange`.
- `Agree` gives `InvalidKey` for keys on different curves, and when the secret would be all zeros.
- As with X25519, derive a key from the secret, and find out by other means who the peer is.

## ML-KEM-768

```oberon
CONST PublicSize* = 1184; CiphertextSize* = 1088; SeedSize* = 64; ExpandedSize* = 2400;
TYPE Secret* = ARRAY 32 OF BYTE;
PROCEDURE Generate*(VAR key: PrivateKey): INTEGER;
PROCEDURE PublicOf*(key: PrivateKey; VAR public: PublicKey): INTEGER;
PROCEDURE Encapsulate*(peer: PublicKey; VAR secret: Secret; VAR ciphertext: BYTES): INTEGER;
PROCEDURE Decapsulate*(key: PrivateKey; ciphertext: BYTES; VAR secret: Secret): INTEGER;
PROCEDURE ImportPrivate*(data: ARRAY OF BYTE; VAR key: PrivateKey): INTEGER;
PROCEDURE ExportPrivate*(key: PrivateKey; VAR data: ARRAY OF BYTE): INTEGER;
PROCEDURE ImportExpanded*(data: ARRAY OF BYTE; VAR key: PrivateKey): INTEGER;
PROCEDURE ExportExpanded*(key: PrivateKey; VAR data: ARRAY OF BYTE): INTEGER;
PROCEDURE WipeSecret*(VAR secret: Secret);
```

- Also `Wipe`, `ImportPublic` and `ExportPublic`. This is key encapsulation of FIPS 203, made to withstand quantum computers. One side sends its public key.
  The other calls `Encapsulate` and sends back the ciphertext. Then both have the secret.
- **`Ok` from `Decapsulate` does not mean that both sides agree.** A damaged or foreign ciphertext of the right length gives `Ok` and a secret that
  nobody else has, as the standard demands: a status would help an attacker to find the private key. Only the next message, encrypted or
  authenticated with a key made from the secret, proves that both have the same.
  [examples/encapsulation/Main.ob](../examples/encapsulation/Main.ob) shows it.
- The two errors of `Decapsulate` say nothing about a secret: `InvalidRange` for a wrong length and `InvalidKey` for a key that is not set.
- Keep a private key as its seed of 64 bytes, with `ExportPrivate`. The expanded form of 2400 bytes is for programs that have nothing else.
  `ExportPrivate` gives `Unsupported` for a key that came in expanded, because its seed cannot be found again.
- `ImportPublic` refuses with `InvalidKey` a wrong length and any number that is not below 3329. `ImportExpanded` also refuses a wrong hash of the public key,
  and a private half that does not belong to the public one. It finds out by one encapsulation with a fixed message.
- ML-KEM does not tell who the peer is. Sign the public key and the ciphertext, or compare them another way.

## X25519MLKEM768

```oberon
CONST PublicSize* = 1216; CiphertextSize* = 1120;
TYPE Secret* = ARRAY 64 OF BYTE;
PROCEDURE Generate*(VAR key: PrivateKey): INTEGER;
PROCEDURE PublicOf*(key: PrivateKey; VAR public: PublicKey): INTEGER;
PROCEDURE Encapsulate*(peer: PublicKey; VAR secret: Secret; VAR ciphertext: BYTES): INTEGER;
PROCEDURE Decapsulate*(key: PrivateKey; ciphertext: BYTES; VAR secret: Secret): INTEGER;
```

- Also `Wipe`, `WipeSecret`, `ImportPublic` and `ExportPublic`. This is the group X25519MLKEM768 of TLS 1.3. The secret holds as long as one of its two parts does.
- The client sends its public key, the server sends the ciphertext. In both, and in the secret, the part of ML-KEM comes first. Give the secret to the key
  schedule of the protocol, never to a cipher.
- A key serves one handshake. So there is no way to store a private key.
- What is said above about `Ok` holds here, too. `InvalidKey` also means that the peer sent one of the values for X25519 that give everyone the
  same secret of zeros. The peer's bytes alone decide that.

## Time and stack

About what one call takes on an Apple M1, optimized, in processor time: the median of 201 rounds while the computer had other work; the fastest rounds took about two thirds of it.

| | ML-KEM-768 | X25519MLKEM768 |
|---|---|---|
| `Generate` | 0.6 ms | 4.0 ms with `PublicOf` |
| `Encapsulate` | 0.6 ms | 7.5 ms |
| `Decapsulate` | 0.7 ms | 4.1 ms |

Each call of ML-KEM and of the hybrid needs 84 KiB of stack, which it zeroes at the end, and the frame of your own procedure.

## Key files

```oberon
IMPORT Keys := Crypto.Keys;

PROCEDURE KindOfText*(text: STRING): INTEGER;
PROCEDURE ReadEd25519Text*(text: STRING; VAR key: Ed25519.PublicKey): INTEGER;
PROCEDURE ReadECDSAText*(text: STRING; VAR key: ECDSA.PublicKey): INTEGER;
PROCEDURE ReadRSAText*(text: STRING; VAR key: RSA.PublicKey): INTEGER;
PROCEDURE WriteEd25519Text*(key: Ed25519.PublicKey; VAR text: STRING): INTEGER;
PROCEDURE ReadEd25519PrivateText*(text: STRING; VAR key: Ed25519.PrivateKey): INTEGER;
PROCEDURE WriteEd25519PrivateText*(key: Ed25519.PrivateKey; VAR text: STRING): INTEGER;
```

- For X25519 the same as for Ed25519. `ReadEd25519Bytes` and the like take a BYTES value that is PEM or DER.
  `WriteEd25519Bytes` gives DER.
- `KindOfText` and `KindOfBytes` say what a public file holds: `Ed25519`, `X25519`, `RSA`, `P256`, `P384` or `Unknown`.
- Public files are SubjectPublicKeyInfo, "BEGIN PUBLIC KEY". That is what `openssl pkey -pubout` writes. Private files are PKCS #8 of
  version 1, "BEGIN PRIVATE KEY", as `openssl genpkey -algorithm ed25519` writes them. Our files are the same, byte for byte.
- **Private files are not encrypted**, and a STRING cannot be wiped. `ReadEd25519Private` and `WriteEd25519Private` use an array that you can
  wipe: `Keys.Ed25519PrivatePEM` = 119 elements for PEM or `Keys.Ed25519PrivateDER` = 48 for DER. To keep a key under a password, seal those bytes with `Crypto.SecretBox`.
- `Syntax` is a malformed file. `Unsupported` is a proper file with something else in it: another kind of key, a certificate, an encrypted
  key, "RSA PUBLIC KEY", "EC PRIVATE KEY", a PKCS #8 file with attributes or with the public key. `InvalidKey` is a proper file whose key the
  module of its algorithm refuses. `TooLarge` is more than 2048 bytes, or more than 1100 of DER in a public file.

Exactly one spelling is read. DER is strict. PEM has 64 characters in every line but the last, line ends in LF or CR LF but not both, no
text before it, and nothing but white space after it. OpenSSL reads more: other line lengths, for example. Every file in the tests that
this library reads is read by OpenSSL as well.

## Statuses

| Status | Meaning |
|---|---|
| `Ok` | Done |
| `NotAuthentic` | The signature is wrong. It never says in what way |
| `InvalidKey` | The key is not set, malformed or unsafe |
| `InvalidRange` | A wrong call: an array of the wrong length, an unknown format or an unknown curve |
| `Unavailable` | The system gave no random bytes. Also an ECDSA signature whose `r` or `s` would be 0, which nobody has seen |
| `NoSpace` | Only without a heap: the array for the signature is too short |
| `Syntax`, `Unsupported`, `TooLarge` | Only from `Crypto.Keys`, as said above. `Unsupported` also from `ECDSA.Generate` for P-384 |
| `Changed` | Only from signing a source: the message was not the same twice |

On failure every result variable is unchanged. `Crypto.Describe(status)` gives a sentence.

## Without a heap

`Crypto.Core.Ed25519`, `ECDSA`, `RSA`, `X25519`, `ECDH`, `MLKEM768`, `X25519MLKEM768` and `Keys` are the same without STRING and BYTES.

## Secrets in the machine code

Making keys, signing, X25519, ECDH, ML-KEM and reading and writing private key files take the same steps for every secret. All arithmetic on secrets uses 32-bit limbs in
64-bit words, with masks in place of branches and no table. Verification handles public data only, and its
time depends on that data.

This was checked in the optimized arm64 code, not in the source. `tests/tools/public_constant_time.capt` follows each
random byte of a program through its instructions and reports every branch, address, jump and division that
depends on one. What it finds is meant:

- `Agree` in `X25519` and `ECDH`: is the shared secret all zeros, so that it is refused?
- `ImportPrivate` in `X25519`, `Ed25519` and `MLKEM768`: is the key all zeros, so that it is refused?
- `ImportPrivate` in `ECDH` and `ECDSA`: is the number from 1 through the group order less 1?
- Signing with Ed25519: was the message the same in both passes?
- Signing with ECDSA: is `r` or `s` 0, and how many zeros stand in front of them in DER? Both are public.
- Making an ML-KEM key: the matrix is drawn from 32 bytes that become part of the public key, and numbers that are too large are thrown away. Only these
  two branches in one procedure are allowed. One more, planted beside them, was reported.
- `ImportExpanded` in `MLKEM768`: is the key a proper one? A good and a damaged ciphertext go the same way.
- Reading a private key file: is every character base64, and is the frame around the key right? The last one is reported because one
  base64 character holds bits of the frame and of the key. For a proper file both always go the same way.
- `Random.Below`: was the drawn number refused? A refused one is thrown away, so this says nothing about the one that is given.

It also found a planted branch on a key bit, a planted index and a missing
sweep of the stack. The program that it followed is `tests/public-constant-time`. The tool looks at the stack below the caller after each of 71 calls.

The second method is the one of the ciphers. `tests/tools/constant_time/trace.capt` with `tests/timing` runs X25519,
Ed25519 and the private key files with 41 different secrets. Every run must leave the same record of branches and addresses. ECDH and ECDSA take
too many steps for that. For ML-KEM-768 it runs `Encapsulate` with different messages, and `Decapsulate` with good and damaged ciphertexts in turn and with
different private halves. Making a key is left out, because its matrix differs. Its control, a comparison that stops early, is found. It also searches the stack for the key after each step with one.

Both tools are here to read, but they are written in a language that is not public yet, so nobody outside can repeat this today. The result holds for the
code of that compiler. It says nothing about other processors, about multiplications whose own time might vary, or
about power, sound and speculation.

Secret byte arrays are wiped with `SYSTEM.WIPE`, which the language promises never to remove. After each operation with a secret the used stack is overwritten with it: 10 KiB, and 84 KiB for ML-KEM, for `PublicOf` and `Agree` of ECDH, and for `Sign` and `PublicOf` of ECDSA.
After each of these calls the same tool found no byte computed from a secret on the stack below the caller, and `tests/stack` looks at every public call. Both are for optimized code.
After a trap nothing is wiped, and processor registers are not covered.

`SYSTEM.WIPE` takes only bytes. The numbers of ML-KEM and the states of the hashes are zeroed with `SYSTEM.FILL`. Nothing promises that a compiler keeps
that. It was checked in the machine code that Oberon 1.2.0+build-1 for macOS arm64 with `-O` makes, and for no other version or target.

## What was checked

On macOS arm64 with Oberon 1.2.0:

- Arithmetic modulo each prime and group order, and modulo odd numbers with extreme limbs: every pair of 20 edge
  values and 100 seeded pairs, against the large numbers of OpenSSL.
- X25519 on values from RFC 7748 and 204 others, among them all spellings of the refused keys.
- RSA with keys of 2048, 2049, 2050, 2056, 3072, 4096 and 8192 bits: signatures by OpenSSL and by a separate model in all six schemes, all accepted by
  OpenSSL and, but for the 2049 bits that it does not take, by Apple's Security framework. Wrong padded blocks of many kinds, made with the private key. Every one-bit change of two
  signatures and of the message.
- Key files: 7 public and 2 private ones as OpenSSL writes them, about 1800 spoiled ones, 12 files with every value of nearly every byte, and
  4000 files with random changes. The expected status comes from a second reader, `tests/tools/oracle/src/KeyFiles.ob`, that shares no code with the library.
- Ed25519 on values from RFC 8032, 30 seeded messages, 34 hand-made cases, and every one-bit change of a signature, its
  message and its key.
- ECDSA on the signatures of RFC 6979 for "sample", 24 signatures by OpenSSL and 24 by CryptoKit in both formats,
  hand-made cases for both curves, and one-bit changes: all on P-256, every fifth on P-384.
- ECDSA signing on both signatures of RFC 6979 for P-256 with SHA-256 and their nonces, on 33 edge and seeded rows, and on 500 random keys with random
  digests: byte for byte what OpenSSL makes with the nonces of the RFC, and OpenSSL verifies each one. Fifteen more nonces for a group order that
  refuses many numbers on the way.
- ECDH on both examples of RFC 5903 for each curve from either side, on 40 edge and seeded rows, and on 250 pairs of random keys for each curve, all
  as OpenSSL agrees them. Refused are points off the curve, coordinates at or above the prime, wrong lengths, other forms, and secrets of zeros.

- ML-KEM-768 on 32 seeds and messages, each with a ciphertext changed in one bit and with one full of ones: keys, ciphertexts and secrets as OpenSSL gives
  them. `tests/tools/live` ran 1000 rounds with new random keys against OpenSSL, in both directions, with both forms of the private key and with one random
  bit of the ciphertext changed, and 1000 public keys with a number at or above 3328, of which both refuse the same. CryptoKit gives the same public
  keys and secrets for 200 seeds (`tests/tools/apple`), a quarter of them with a damaged ciphertext, and its own ciphertexts give the same secrets here.
- ML-KEM-768 on the published values. `tests/public-mlkem` holds a part of them, 864 cases with their sources, licences and commits in `src/OfficialCases.ob`: 35 seeds
  with their keys, 9 ciphertexts for a given message, 23 ciphertexts to open, 785 keys to refuse or accept, and what has a wrong length.
- All published values for this size in these files ran once: NIST ACVP-Server at commit 3adf083773 (80 cases), Wycheproof at cb2308fa39 (575) and C2SP/CCTV at
  b88c4b2062 (782). All agree but the two seeds of one case of CCTV, `unluckysample`. Its file was made with a draft of FIPS 203, which hashed the seed without the
  rank, so the seeds do not give its keys. OpenSSL and the values of NIST and Wycheproof agree with this package. The keys, message, ciphertext and secret of that case are right here.
- `Encapsulate` draws its own message. A value with a given message is checked in the internal procedure that `Encapsulate` calls after that.
- The code of ML-KEM, run with the size of ML-KEM-512, on the values in the self test of AWS-LC. This package does not offer that size.
- X25519MLKEM768 against its two parts, and in 1000 rounds in each direction against OpenSSL.
- What replaces a division by 3329, against the division: around every multiple up to 2^28, and for every number in each width of compression.

The values that are marked as those of an RFC were compared with OpenSSL and CryptoKit, those of RFC 6979 and RFC 5903 with OpenSSL alone. They give exactly the same.

## Not supported

ML-KEM-512 and ML-KEM-1024, key files for ML-KEM, signing with ECDSA on P-384, signing and encryption with RSA, key files for ECDH and for private ECDSA keys, encrypted key files, certificates and other curves.
