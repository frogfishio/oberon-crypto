# @oberon/crypto

Cryptography for Oberon-07z. Encrypt with one key, sign messages with a shared secret or with a key pair, derive keys, hash
data, and draw random values from the operating system. All of it is native code, and all of it also
works without a heap.

It is tested against OpenSSL and, where they have the algorithm, against Apple CryptoKit, the C code of the BLAKE3 authors
and the Rust crate age. On macOS arm64 the optimized machine code that handles secrets was also followed for branches, addresses and divisions
that depend on them. See [How it is checked](#how-it-is-checked).

**Build programs that handle secrets with `-O`.** Whether branches and addresses depend on a secret, and so whether the time of a call can
tell something about it, was looked at only in optimized code. `oberon build` and `oberon run` without `-O` make other code, which nobody has followed.

## Which one do I need?

| You want to | Use |
|---|---|
| Hide data and notice any change to it | `Crypto.SecretBox` |
| The same with a password | `Crypto.PasswordBox` |
| The same for a file too long for memory | `Crypto.SealedFile` |
| Store and check passwords | `Crypto.Password` |
| Make a key from a password | `Crypto.Argon2id` |
| Prove that a message comes from someone who shares a secret | `Crypto.HMAC256` |
| Sign so that anyone can check it, without sharing a secret | `Crypto.Ed25519` |
| Check a signature that others made with ECDSA or RSA | `Crypto.ECDSA`, `Crypto.RSA` |
| Sign for someone who asks for ECDSA on P-256 (ES256) | `Crypto.ECDSA` |
| Read a key from a PEM or DER file, or write one | `Crypto.Keys` |
| Agree on a secret with someone over an open line | `Crypto.X25519`, or `Crypto.ECDH` where P-256 or P-384 is asked for |
| The same, safe also from a quantum computer that somebody builds later | `Crypto.MLKEM768`, or `Crypto.X25519MLKEM768` for TLS 1.3 |
| Check a download, name content | `Crypto.SHA256` |
| Make tokens, salts, random numbers | `Crypto.Random` |
| Make several keys from one strong secret | `Crypto.HKDF`, or `DeriveKey` of `Crypto.BLAKE3` |
| Read old data that says PBKDF2 or scrypt | `Crypto.PBKDF2`, `Crypto.Scrypt` |
| Compare two secrets | `Crypto.Equal`, never `=` or `Bytes.Equal` |
| Speak a protocol that dictates the nonce | `Crypto.ExplicitNonce`, further down |

All hashes: `Crypto.SHA224`, `SHA256`, `SHA384`, `SHA512`, `SHA512x256` (SHA-512/256), `SHA3x256`, `SHA3x512`
(SHA3-256, SHA3-512, because a name cannot hold a hyphen), `SHAKE128`, `SHAKE256`, `BLAKE2b`, `BLAKE2s`,
`BLAKE3`. `Crypto.Legacy.SHA1` is **broken** and only for protocols that demand it, such as the
WebSocket handshake.

## Hash a file

```oberon
MODULE Main;
(* Print the SHA-256 of a file of any size, like sha256sum. *)
IMPORT Crypto.SHA256, Bytes, IO, IO.Console, IO.Files, Process;

PROCEDURE HashFile(path: STRING; VAR digest: SHA256.Digest): BOOLEAN;
VAR f: Files.File; s: SHA256.State; block: ARRAY 32768 OF BYTE; part: Bytes.Range; status, closed: INTEGER;
BEGIN
  SHA256.Open(s); status := Files.OpenRead(f, path);
  WHILE status = IO.Ok DO
    status := Files.ReadSome(f, block, 0, LEN(block), part.count);
    part.start := 0; ASSERT(SHA256.UpdateRange(s, block, part) = SHA256.Ok)
  END;
  closed := Files.Close(f); ASSERT(SHA256.Finish(s, digest) = SHA256.Ok);
  RETURN status = IO.End
END HashFile;

PROCEDURE main(): INTEGER;
VAR path: STRING; digest: SHA256.Digest; line: STRING; result: INTEGER;
BEGIN
  result := 1;
  IF Process.Argument(0, path) # Process.Ok THEN line := "Give the name of a file."
  ELSIF ~HashFile(path, digest) THEN line := "The file cannot be read."
  ELSE line := SHA256.Hex(digest); result := 0 END;
  ASSERT(Console.PrintLine(line) = IO.Ok);
  RETURN result
END main;
END Main.
```

This is [examples/hash-file/Main.ob](examples/hash-file/Main.ob). For a text, `SHA256.HashText(text, digest)` does it in one call.

## A first program that encrypts

```oberon
MODULE Main;
IMPORT Crypto, Crypto.SecretBox, IO, IO.Console;

PROCEDURE Print(line: STRING);
BEGIN ASSERT(Console.PrintLine(line) = IO.Ok) END Print;

PROCEDURE main(): INTEGER;
VAR key, other: SecretBox.Key; sealed: BYTES; text: STRING; status, wrong: INTEGER;
BEGIN
  (* Make a key once, keep it with SaveKey, and seal any number of messages with it. *)
  status := SecretBox.NewKey(key);
  IF status = SecretBox.Ok THEN status := SecretBox.SealText(key, "Meet at noon.", sealed) END;
  IF status = SecretBox.Ok THEN status := SecretBox.OpenText(key, sealed, text) END;
  Print("With the right key: " + Crypto.Describe(status));
  IF status = SecretBox.Ok THEN
    Print("The text: " + text);
    (* Another key, or one changed bit, is refused. text stays as it was. *)
    wrong := SecretBox.NewKey(other);
    IF wrong = SecretBox.Ok THEN wrong := SecretBox.OpenText(other, sealed, text) END;
    Print("With another key: " + Crypto.Describe(wrong));
    IF wrong # SecretBox.NotAuthentic THEN status := 1 END
  END;
  SecretBox.WipeKey(key); SecretBox.WipeKey(other);
  RETURN status
END main;
END Main.
```

This program is [examples/box/Main.ob](examples/box/Main.ob). It prints

```text
With the right key: The operation succeeded.
The text: Meet at noon.
With another key: The data or its signature was changed, or the key does not fit.
```

## Install

The commands below use a Unix shell. Gritpack shows you the [Oberon](https://oberonlang.org) compiler licence and asks you to accept it.

```sh
curl -fsSL https://get.gritpack.org/install/gritpack | sh
export PATH="$HOME/.frogfish/gritpack/bin:$PATH"
gritpack install oberon
oberon new demo
cd demo
gritpack add @oberon/crypto 1.0.0
gritpack add @oberon/stdlib 1.0.0
```

Then put one of the programs above in `src/Main.ob` and run it with `oberon run`.

Every program under `examples` is one file: put its `Main.ob` in the same place.

## Encrypt: Crypto.SecretBox

```oberon
CONST KeySize* = 32; Overhead* = 40;
PROCEDURE NewKey*(VAR k: Key): INTEGER;
PROCEDURE LoadKey*(VAR k: Key; secret: ARRAY OF BYTE): INTEGER;
PROCEDURE SaveKey*(k: Key; VAR secret: ARRAY OF BYTE): INTEGER;
PROCEDURE WipeKey*(VAR k: Key);
PROCEDURE SealText*(k: Key; text: STRING; VAR sealed: BYTES): INTEGER;
PROCEDURE SealBytes*(k: Key; data: BYTES; VAR sealed: BYTES): INTEGER;
PROCEDURE OpenText*(k: Key; sealed: BYTES; VAR text: STRING): INTEGER;
PROCEDURE OpenBytes*(k: Key; sealed: BYTES; VAR data: BYTES): INTEGER;

(* The same, tied to a text that is checked, but neither hidden nor stored. *)
PROCEDURE SealTextWith*(k: Key; text, associated: STRING; VAR sealed: BYTES): INTEGER;
PROCEDURE SealBytesWith*(k: Key; data: BYTES; associated: STRING; VAR sealed: BYTES): INTEGER;
PROCEDURE OpenTextWith*(k: Key; sealed: BYTES; associated: STRING; VAR text: STRING): INTEGER;
PROCEDURE OpenBytesWith*(k: Key; sealed: BYTES; associated: STRING; VAR data: BYTES): INTEGER;
```

- Every seal draws a fresh random nonce and stores it in front, so there is no nonce to get wrong.
  One key serves for any number of messages.
- A sealed message is 24 bytes of nonce, the XChaCha20-Poly1305 text and 16 bytes of tag.
- `NotAuthentic` is the one answer to a wrong key, a changed or cut message and different associated data.
  Nothing is decrypted before the tag has been checked, and the output variable stays as it was.
- Sealing does not stop anyone from replaying, swapping or dropping whole messages. `associated` in the calls that end in `With` ties a
  message to its place: a recipient, a file name, a counter. There is no cost here; in `PasswordBox` these calls take one too.
  **Do not exchange the text and `associated`.** The status would be `Ok`, but the text is not in the sealed message: it is lost.
- The length of the text is visible.
- A key of the wrong length, one of all zero and one never loaded give `InvalidKey`. A password is not a key.
- `Crypto.Core.SecretBox` does the same on byte arrays, without a heap, with `SealRange` and `OpenRange`.

## Encrypt with a password: Crypto.PasswordBox

```oberon
status := PasswordBox.SealText("correct horse battery", "Meet at noon.", sealed);
status := PasswordBox.OpenText("correct horse battery", sealed, text);
```

[examples/password-box/Main.ob](examples/password-box/Main.ob) is the whole program.

- **Keep the order: first the password, then the text.** Exchanged, the status is `Ok` all the same, and the text has become the password. Open what you
  have sealed before you delete the original.
- The message holds all that is needed to open it but the password: whoever has it can try passwords for as long as he likes. So take a
  long one. It is 98 bytes longer than the text.
- `NotAuthentic` answers a wrong password, a changed message and another associated text, without telling which. `Unsupported` is
  another version of the format, or something else altogether, `Syntax` a message that is cut short,
  `TooLarge` one that demands more than 256 MiB, 64 lanes or 768 MiB written in all passes. These three come before any memory is taken.
- **On a server, limit how many of these calls run at a time.** Who sends you a message to open chooses its cost: up to 256 MiB of
  memory and seconds of processor time for each.
- For a file, make a key with `SealedFile.NewKey` and lock it: `SealKey(password, key, sealed)` gives `KeyBytes` = 130 bytes
  to write in front of the file. `OpenKey(password, sealed, key)` gives the key back. A new password changes only these bytes.
- `SealBytes` and `OpenBytes` take `BYTES`. In the calls that end in `With` everything can be chosen, as in
  `SealTextWith(password, text, associated, cost, sealed)` and `OpenTextWith(password, sealed, associated, most, text)`. `associated` ties the message to
  its place, as in `SecretBox`: it is checked, but neither hidden nor stored, so a text given in its place is lost. When sealing `cost` is the one to use,
  when opening `most` is the highest to accept. `Defaults(cost)` fills a `Cost` with 64 MiB, 3 passes and 4 lanes, the second recommendation of RFC 9106, and `Limits(most)` with
  what the simple calls accept.
- **On a computer that you share with programs you do not trust, take a key and not a password.** Argon2id chooses the places in memory by the password, on
  purpose. A program on the same processor that watches its cache may learn something about the password from that.
- The format is written down in `src/Crypto/PasswordBox.ob`. The cost stands in each message, so another default later opens old ones.

## Encrypt a file: Crypto.SealedFile

For data too long for memory. Feed it in pieces of any size and write out what comes back.

[examples/locked-file/Main.ob](examples/locked-file/Main.ob) is a whole program that encrypts a file on the disk with a password and opens it again.
The new file appears only when all of it is right. In short, without the checks of each status:

```oberon
status := SealedFile.NewKey(key); status := SealedFile.StartSealing(s, key, piece);   (* write piece *)
status := SealedFile.Add(s, data, piece);    (* as often as needed; write piece, which may be empty *)
status := SealedFile.Finish(s, piece);       (* write piece *)

status := SealedFile.StartOpening(s, key);
status := SealedFile.Add(s, data, piece);    (* as often as needed *)
status := SealedFile.Finish(s, piece);       (* only its Ok says that the file is whole *)
```

[examples/file/Main.ob](examples/file/Main.ob) does this in memory.

- `NotAuthentic` answers a wrong key and any change, reordering, cut or extension. It closes the state.
- **Do not copy a `State` that is open.** It is a plain record, so Oberon lets you, but both copies would go on with the same chunk numbers, and
  two texts under one number give away both. No status tells.
- What `Add` gives while opening is genuine, but a cut end is only seen by `Finish`. Do not act on the text before.
- The encryption is a published construction, followed exactly: the payload of the age file format
  (age-encryption.org/v1), which is STREAM by Hoang, Reyhanitabar, Rogaway and Vizar (2015) over ChaCha20-Poly1305 in chunks
  of 64 KiB, with a payload key from HKDF-SHA-256 and 16 random bytes that stand in front.
- What is our own: the key has 32 bytes where age uses 16, and there is no age header with recipients. So the
  `age` program cannot read these files. There is also no magic number and no associated data.
- Keys are those of `SecretBox`: `NewKey`, `SaveKey`, `LoadKey`, `WipeKey`. `Crypto.Core.SealedFile` works chunk by chunk on arrays.

## Speak a protocol that dictates the nonce

To protect data of your own, use `SecretBox` or `SealedFile` and skip this section. `Crypto.ExplicitNonce.AESGCM`,
`ChaCha20Poly1305` and `XChaCha20Poly1305` take a nonce that you choose. **One nonce used twice under one key
reveals both texts and lets anyone forge.** Only use it for a protocol that says how to make the nonce.
`Open(s, key, nonce)`, `Associate` as often as needed, then one `Encrypt` or `Decrypt` in place, which closes the state, also when the tag is wrong.
**Do not copy a `State` that is open**: the copy would use the same nonce, and no status tells.

- `AESGCM` is AES-128 or AES-256 by the length of the key. One text has at most 2^36 - 32 bytes, which is enforced. One key
  may serve at most 2^32 messages with random nonces of 12 bytes (NIST SP 800-38D). No module can count that
  across messages, so it is up to you. Better count the nonces up. `OpenAnyNonce` takes other lengths, for old formats.
- `ChaCha20Poly1305` has the same short nonce: count it. The 24 bytes of `XChaCha20Poly1305` may be drawn at random.

## Sign with a shared secret: HMAC

```oberon
MODULE Main;
IMPORT Crypto.HMAC256, IO, IO.Console;

PROCEDURE main(): INTEGER;
VAR key: HMAC256.Key; tag: HMAC256.Tag; status, result: INTEGER;
BEGIN
  (* Sign a webhook, then check the signature that came with one. *)
  result := 1;
  status := HMAC256.LoadKeyText(key, "a long random secret of the service");
  IF status = HMAC256.Ok THEN status := HMAC256.SignText(key, "order=17", tag) END;
  IF status = HMAC256.Ok THEN
    ASSERT(Console.PrintLine(HMAC256.Hex(tag)) = IO.Ok);
    IF HMAC256.IsHex(tag, "b1c0") THEN result := 2
    ELSIF HMAC256.VerifyText(key, "order=17", tag) & ~HMAC256.VerifyText(key, "order=18", tag) THEN result := 0 END
  END;
  HMAC256.WipeKey(key);
  RETURN result
END main;
END Main.
```

- `HMAC256`, `HMAC384` and `HMAC512` are alike. Load a key, then `Sign` or `Verify` text, bytes, an array or a range.
- `Verify` and `IsHex` do not stop at the first wrong byte, and are TRUE only for the whole tag. Do not compare tags yourself.
- A key needs at least 16 bytes. One of all zero is taken, because RFC 6979 begins with it, so check that yours has been
  filled. `LoadShortKey` takes any of at least one byte, for old protocols. An empty key gives `InvalidKey`.
- For a stream: `Open(s, key)`, `Update...`, then `Finish(s, tag)` or `FinishVerify(s, tag)`, which also wipe the state.

## Sign with a key pair: Crypto.Ed25519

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

- Keep the private key, give the public one to everybody. A private key does not fit where a public one belongs: the
  program does not compile.
- `NotAuthentic` is the one answer to every wrong signature.
- `Crypto.ECDSA` signs on P-256, as in `ECDSA.Generate(ECDSA.P256, key)`, and checks signatures on P-256 and P-384, `Crypto.RSA` checks those of RSA keys, `Crypto.X25519` and `Crypto.ECDH` agree on a secret,
  `Crypto.MLKEM768` and `Crypto.X25519MLKEM768` do so with ML-KEM of FIPS 203, and `Crypto.Keys` reads and writes key files.
- **After agreeing on a secret, derive a key from it.** With `Crypto.X25519`, `Crypto.ECDH` and the KEMs, give the secret to `Crypto.HKDF` with an `info` that names
  the use, and load the result into `SecretBox`. Never load the secret itself.
- A private key of all zero is refused on import, as an array that nobody filled.
- ML-KEM-768 agrees with OpenSSL, with CryptoKit and with the published values of NIST, Wycheproof and C2SP/CCTV. One case of CCTV gives seeds of a draft of the
  standard, and those were left out. All 1437 cases for this size ran once, 864 of them stand in the tests, and [docs/PUBLIC-KEY.md](docs/PUBLIC-KEY.md) has the sources
  and commits. Values with a given message check the code below `Encapsulate`, which draws its own. Its calls need up to 23 KiB of stack and then zero 84 KiB, which must be there.
- [docs/PUBLIC-KEY.md](docs/PUBLIC-KEY.md) has the interfaces, exactly which signatures are accepted, and how it is checked.

Give the public key away as a file, and check a signature with that file. OpenSSL reads and writes the same files.

```oberon
MODULE Main;
(* Give a public key away as a file, and check a signature with that file. OpenSSL reads and writes the same files. *)
IMPORT Crypto, Crypto.Ed25519, Crypto.Keys, IO, IO.Files, IO.Console;

CONST Name = "public.pem";

(* The one who signs. *)
PROCEDURE Sign(VAR signature: BYTES): INTEGER;
VAR key: Ed25519.PrivateKey; public: Ed25519.PublicKey; file: STRING; report: Files.Report; status: INTEGER;
BEGIN
  status := Ed25519.Generate(key);
  IF status = Ed25519.Ok THEN status := Ed25519.PublicOf(key, public) END;
  IF status = Ed25519.Ok THEN status := Ed25519.SignText(key, "Pay Ada 5 coins", signature) END;
  Ed25519.Wipe(key);
  IF status = Ed25519.Ok THEN status := Keys.WriteEd25519Text(public, file) END;
  IF status = Keys.Ok THEN ASSERT(Files.WriteText(Name, file, report) = IO.Ok) END;
  RETURN status
END Sign;

(* The one who checks has the file, the message and the signature. *)
PROCEDURE Check(signature: BYTES): INTEGER;
VAR public: Ed25519.PublicKey; file: STRING; report: Files.Report; status: INTEGER;
BEGIN
  ASSERT(Files.ReadText(Name, Keys.MaxBytes, file, report) = IO.Ok);
  status := Keys.ReadEd25519Text(file, public);
  IF status = Keys.Ok THEN status := Ed25519.VerifyText(public, "Pay Ada 5 coins", signature) END;
  RETURN status
END Check;

PROCEDURE main(): INTEGER;
VAR signature: BYTES; status: INTEGER;
BEGIN
  status := Sign(signature);
  IF status = Ed25519.Ok THEN status := Check(signature) END;
  ASSERT(Console.PrintLine(Crypto.Describe(status)) = IO.Ok);
  RETURN status
END main;
END Main.
```

This program is [examples/keys/Main.ob](examples/keys/Main.ob). It leaves `public.pem` in the current folder.

## Store passwords: Crypto.Password

```oberon
MODULE Main;
IMPORT Crypto, Crypto.Password, IO, IO.Console;

PROCEDURE main(): INTEGER;
VAR stored: STRING; status: INTEGER;
BEGIN
  (* When the user chooses a password, store this text. It holds a fresh salt and the cost. *)
  status := Password.HashPassword("correct horse battery", stored);
  IF status = Password.Ok THEN
    ASSERT(Console.PrintLine(stored) = IO.Ok);
    (* At the next login. Only Ok lets the user in. *)
    status := Password.CheckPassword("correct horse battery", stored);
    ASSERT(Console.PrintLine("The right password: " + Crypto.Describe(status)) = IO.Ok);
    ASSERT(Console.PrintLine("Another password: " + Crypto.Describe(Password.CheckPassword("Correct horse battery", stored))) = IO.Ok)
  ELSE ASSERT(Console.PrintLine(Crypto.Describe(status)) = IO.Ok) END;
  RETURN status
END main;
END Main.
```

- `HashPassword(password, text)` gives the usual `$argon2id$v=19$m=19456,t=2,p=1$salt$hash`, which other programs can read.
- `CheckPassword` gives `Ok` for the right password only, `NotAuthentic` for a wrong one, `Syntax` or `Unsupported` for a text it
  cannot check. A text that demands more than 256 MiB, 64 lanes or 1 GiB written in all passes is `TooLarge`, before any
  memory is allocated.
- After a successful login, ask whether to hash the password again. `NeedsRehash(text)` belongs to `HashPassword`: it is TRUE when the text is
  weaker than the default. `NeedsRehashWith(text, cost)` belongs to `HashPasswordWith(password, cost, text)`: it is TRUE when the text was made
  with any other cost than this one, so a cost that you raise or lower reaches every user at his next login.
- A cost of your own is a `Password.Cost`: begin with `Password.Defaults(cost)`, then change `cost.memory`, in KiB, `cost.passes` or `cost.lanes`.
  `Crypto.Argon2id` has the same type and the same `Defaults`.
- **On a server, limit how many checks run at a time.** Each login takes the memory and the time of the stored cost, by default 19 MiB and a
  quarter of a second, whether the password is right or not.
- The default is Argon2id with 19 MiB, 2 passes and 1 lane, the least that the OWASP Password Storage Cheat Sheet advises. It
  took 0.20 to 0.25 seconds on an Apple M1 that did other work, too, and was set to save power. The second recommendation of RFC 9106, 64 MiB, 3 passes and
  4 lanes, took 1.2 to 1.3 seconds, because lanes are computed one after the other. An attacker has faster code than this, so
  raise the cost with `HashPasswordWith` as far as your server can bear.
- **Argon2id reads memory at places that depend on the password**, from the second half of the first pass on. scrypt does
  so too. That is their design. It keeps out attackers with special hardware, and it may tell something to a program that shares
  the processor's cache.
- `Crypto.Argon2id` gives a key from a password, for `SecretBox` or `SealedFile`: `Derive(password, salt, cost, key)`.
  To encrypt with a password, `PasswordBox` does all of that. `Crypto.Scrypt` is for old data. Both have a `DeriveArray` that takes the password in an array you can wipe.
- Passwords count as their UTF-8 bytes. Two ways to type the same accent may differ. An empty password is `InvalidKey`.

## Derive keys

```oberon
(* Crypto.HKDF, also SHA384 and SHA512, and the two halves Extract and Expand *)
PROCEDURE SHA256*(secret, salt, info: ARRAY OF BYTE; VAR output: ARRAY OF BYTE): INTEGER;
(* Crypto.BLAKE3 *)
PROCEDURE DeriveKey*(context, material: ARRAY OF BYTE; VAR output: ARRAY OF BYTE): INTEGER;
(* Crypto.PBKDF2, also SHA384 and SHA512 *)
PROCEDURE SHA256*(password: STRING; salt: ARRAY OF BYTE; iterations: INTEGER; VAR output: ARRAY OF BYTE): INTEGER;
```

All fill the whole of `output`, which may be the same array as any input. HKDF gives at most 255 digests, 8160 bytes with SHA-256.
HKDF and `DeriveKey` need a secret that is already strong. Give each use its own `info` or `context`.
**Keep the order: the secret before the salt, the context before the material.** Exchanged, they give `Ok` and another key.
HKDF and `DeriveKey` also take a secret of all zero, because TLS 1.3 and the published values of BLAKE3 have one. So check that yours has
been filled.

Three calls take parts of arrays: `SHA256Range(secret, secretPart, salt, saltPart, info, output)` of HKDF, `DeriveKeyRange` of BLAKE3, and
`SHA256Range(password, salt, part, iterations, output)` of PBKDF2. PBKDF2 is for passwords in formats that ask for it, and costs an attacker little memory. An empty password gives
`InvalidKey`, while other implementations accept one.

## Hash

Every hash has the same interface. This is `Crypto.SHA256`:

```oberon
CONST Size*; MaxBytes*;
TYPE Digest* = ARRAY Size OF BYTE; State* = RECORD (* private *) END;

(* One call. *)
PROCEDURE HashText*(text: STRING; VAR digest: Digest);
PROCEDURE HashBytes*(data: BYTES; VAR digest: Digest);
PROCEDURE Hash*(data: ARRAY OF BYTE; VAR digest: Digest);
PROCEDURE HashRange*(data: ARRAY OF BYTE; part: Bytes.Range; VAR digest: Digest): INTEGER;
PROCEDURE Hex*(digest: Digest): STRING;

(* Piece by piece. *)
PROCEDURE Open*(VAR s: State);
PROCEDURE UpdateText*(VAR s: State; text: STRING): INTEGER;
PROCEDURE UpdateBytes*(VAR s: State; data: BYTES): INTEGER;
PROCEDURE Update*(VAR s: State; data: ARRAY OF BYTE): INTEGER;
PROCEDURE UpdateRange*(VAR s: State; data: ARRAY OF BYTE; part: Bytes.Range): INTEGER;
PROCEDURE Finish*(VAR s: State; VAR digest: Digest): INTEGER;
PROCEDURE Wipe*(VAR s: State);
```

- The ending says what goes in: `Text` a STRING as UTF-8, `Bytes` a BYTES value, `Range` part of a byte
  array. No ending means the whole array, so a byte literal such as `"abc"::bytes` fits too.
- `Hex` gives lowercase text, two digits a byte.
- A state is a plain record. Assign it to fork it. It holds no resource and needs no closing.
- The digest may be written over the input, as in `SHA256.Hash(digest, digest)`.
- Do not make a MAC by hashing a key with a message, and do not store the plain hash of a password.

The program [examples/src/Main.ob](examples/src/Main.ob) hashes in one call, in pieces and with a fork.

What some of them add:

- `SHAKE128` and `SHAKE256` have no `Digest`. They fill whatever array you give, and have no `Hex`.
- `BLAKE2b` and `BLAKE2s`: `OpenSize(s, size)` for a shorter digest, `OpenKeyed(s, key, size)` for a MAC, and
  `FinishTo(s, output)` to end either.
- `BLAKE3`: `FinishLong(s, output)` for any length, `OpenKeyed(s, key)` for a MAC with a key of 32 bytes,
  `OpenDerive(s, context)` and `DeriveKey`.
- `OpenKeyed` refuses a key of all zero with `InvalidKey`. With a MAC of BLAKE2 or BLAKE3, compare tags with
  `Crypto.Equal` and wipe the state. HMAC does both for you.

## Random values: Crypto.Random

```oberon
CONST MaxBytes* = 16777216;
PROCEDURE Fill*(VAR data: ARRAY OF BYTE): INTEGER;
PROCEDURE Bytes*(count: INTEGER; VAR value: BYTES): INTEGER;
PROCEDURE Below*(n: INTEGER; VAR value: INTEGER): INTEGER;
```

- `Fill` fills the whole array. `Bytes` gives a new value of `count` bytes. `Below` gives a number
  from 0 through `n - 1`, each equally likely. See [examples/random/Main.ob](examples/random/Main.ob).
- A token as text, 64 hexadecimal digits that nobody can guess. A `Digest` is an array of 32 bytes, and `Hex` shows any 32 bytes:

  ```oberon
  VAR token: SHA256.Digest; text: STRING; status: INTEGER;
  ...
  status := Random.Fill(token);
  IF status = Random.Ok THEN text := SHA256.Hex(token) END;
  ```

- Every byte comes from the operating system's `getentropy`. There is no generator, seed or mixing here,
  and no weaker source to fall back to.
- Always check the status. A call gives everything or fails. After a failure the array is all zero, the
  BYTES value is empty and the number is -1. None of these may be used as a key or token.
- On Linux a program that uses this, or a module that makes keys, salts or nonces, needs the C library: `oberon build . --crt -l c`.
  On macOS it needs no flag. Programs that do not use it do not contain the binding. Windows has no such call.

The standard library's `Random` is a different module, for repeatable simulations. Never use it for secrets.

## Secrets in memory

- A `Key` and a state are records. `WipeKey` and `Wipe` zero them, and `Crypto.Wipe(array)` zeroes an array, even if
  nothing reads it again. Do this when you are done.
- **STRING and BYTES values cannot be wiped.** They stay in memory until the space is used again, and may have
  been copied. That holds for a password in a STRING and for a text that `OpenText` returns. Where it
  matters, use the modules under `Crypto.Core` and arrays you own.
- The library wipes its own copies of keys, each in one of three ways, and they are not equally strong:
  - **Bytes** go through `SYSTEM.WIPE`, and the language promises that these writes stay. That covers every key of
    `SecretBox`, `SealedFile` and ChaCha20-Poly1305 and their whole states, and every tag, digest and block that waits in a state.
  - **Numbers** in the states of SHA-2, SHA-3, SHAKE, BLAKE and GHASH, in the round keys of AES and so in HMAC keys are set to
    zero before a call of `SYSTEM.FILL`. No rule of the language keeps such a write. Oberon 1.2.0 does, in optimized code for macOS
    arm64: the tracing tool looks at the memory of each of these states, and must be run again for a new compiler.
    For the small working arrays of Argon2id and scrypt it counts the calls in the machine code instead.
  - **Local variables** cannot be wiped at all: the compiler keeps them in registers and puts copies on the stack where it likes.
    So the procedures that handle secrets do their work in an inner procedure, and write zeros over the stack that it used as the
    last thing before they return: 10 KiB, and 84 KiB for Argon2id, scrypt, PBKDF2, HKDF, ML-KEM, ECDH, signing with ECDSA, passwords, files, and calls that make a STRING or BYTES
    value. The outer procedure reads no secret itself, so no register that it saves holds one.
    **In the middle of a message** `Open`, `Update` and `Finish` of hashes, and `Update` of HMAC, may leave on the stack what the state itself still keeps.
    `Wipe`, and `Finish` of HMAC, zero it. `OpenKeyed` and `OpenDerive`, which take a key, zero the stack at once. After hashing a secret in pieces, call `Wipe`.
- What nobody wipes: processor registers, and what your own program saves of them on the stack, the stack of a program that is stopped between two calls of one message, swap and crash dumps, and
  copies that your own program or the system made.

## Statuses

| Status | Meaning |
|---|---|
| `Ok` | Done |
| `InvalidRange` | The range does not lie inside the array, or a count or size is not allowed |
| `Closed` | The state was never opened, or it is finished. Call `Open` to start again |
| `TooLarge` | Over the limit of the algorithm |
| `Unavailable` | The system gave no random bytes |
| `InvalidKey` | The key was never loaded, has a wrong length, or is a public key that is malformed or unsafe. An encryption key and a private key of all zero are refused too, as arrays that nobody filled, and so is a key for a MAC of BLAKE |
| `NotAuthentic` | The message, its tag or signature, or the key is not the right one |
| `NoSpace` | The output array is too small |
| `Syntax`, `Unsupported` | `Crypto.Password`, `PasswordBox` and `Crypto.Keys`: the text, message or key file is malformed, or of another kind |
| `Changed` | `Crypto.Ed25519` only: a message read in blocks was not the same twice while it was being signed |
| `NoMemory` | `Crypto.Password`, `PasswordBox`, `Argon2id` and `Scrypt`: the system has no memory left |
| `NotText` | `OpenText` only: a genuine message that is not UTF-8 |

On failure outputs are unchanged, except as said for `Crypto.Random`. States are unchanged too, except that `NotAuthentic` closes those of
`SealedFile` and `ExplicitNonce`. `Crypto.Describe(status)` gives a
sentence. The numbers are the same in every module, and `Crypto` exports them all.

## Limits

A hash takes up to `MaxBytes`: 2^61 - 1 for SHA-1, SHA-224 and SHA-256, which is the limit of the standard, and
2^63 - 1 for the others. One ChaCha20-Poly1305 text has at most 256 GiB, one AES-GCM text 64 GiB. `SecretBox` keeps the whole message
in memory. Time is linear in the input. [LIMITS.md](LIMITS.md) lists every limit, with its reason and what happens there.

## Speed

Nanoseconds per byte for one message of 16 KiB, including the start of the message, with `oberon build -O` and Oberon 1.2.0+build-1.
The numbers are not exact, for both machines did other work at the same time. For the M1 they are the fastest and the slowest run: it was set to save
power, which slows it down at times. For Linux they are the fastest.

| | Apple M1, macOS | Core i9-9980HK, Linux x86-64 |
|---|---|---|
| ChaCha20-Poly1305 | 5 to 9 | 7 |
| AES-256-GCM | 33 to 58 | 57 |
| SHA-256 | 12 to 18 | 18 |

**Build with `-O`.** A debug build checks more and is far slower: 80 to 90 for ChaCha20-Poly1305, about 600 for AES-256-GCM.
A message of 40 bytes under a loaded key took about 1.7 to 3.2 microseconds on the M1 with ChaCha20-Poly1305 and about 4.1 to 7.2 with AES-256-GCM.
`tests/tools/speed` is the program that measured this: put the
package into a workspace with the library and build it.

Zeroing the stack after a call took about 180 to 350 nanoseconds on the M1, and about 1000 to 2000 for the calls that go deeper. A program that makes many short
hashes calls `Open`, `Update` and `Finish` for each and `Wipe` once after the last: that zeroes the stack once for all of them.
[docs/CHECKS.md](docs/CHECKS.md#what-zeroing-the-stack-costs) has the table.

## Without a heap

`Crypto.Core.SHA256` is `Crypto.SHA256` without the STRING and BYTES procedures. It builds with
`--heap none`. HMAC, BLAKE, PBKDF2, `SecretBox`, `Random`, `Equal` and `Wipe` follow the same pattern. `Crypto.HKDF` and
`Crypto.ExplicitNonce` need no heap as they are. `Password`, `PasswordBox`, `Argon2id` and `Scrypt` always need one. The types are the same, so a key, state or digest can pass
between the two layers.

Modules under `Crypto.Internal` are private to this package and may change at any time.

## How it is checked

- **Results** are compared with OpenSSL 4.1.0, the C code of the BLAKE3 authors, Apple CryptoKit, the Rust crate age, published examples, and for ML-KEM-768 the
  values of NIST, Wycheproof and CCTV:
  every length around the block limits, every cut in two, and every one-bit change of a short message, its key, nonce and tag.
- **Constant time**, on macOS arm64 only: one tool follows secrets through the machine code that `-O` makes, another compares runs with different secrets.
  They found no branch, address or division that depends on one, except in Argon2id and scrypt, which read memory by design. Public are the verdict itself, `Ok` or `NotAuthentic`, whether a key is all zeros and so refused, and whether text and tag are one array and so refused.
  On Linux x86-64 the results are tested, but the timing has not been traced.
- **The stack**, on macOS arm64 and Linux x86-64, with and without `-O`: a test looks at it after each public procedure that takes or makes a secret, whether the
  call succeeds or fails, and finds nothing that depends on the secret. The exceptions are calls in the middle of a message, before `Wipe`.
- **What nobody has checked:** other processors and compilers, instructions whose own time varies, such as multiplication, and leaks through power, sound
  or speculation.
- **Your compiler makes the code.** This package is source. The timing, on an Apple M1, and the stack were looked at in the code of
  Oberon 1.2.0+build-1 and 1.3.1+build-794. A newer compiler can be expected to give the same results, and the tests show it, but it can bring in a branch on a secret, or leave a copy of one in
  memory, that we have not seen. Until we name it here, take that as open.
  What is zeroed on the stack after a call depends on how the compiler lays out its frames, so with another compiler run `tests/stack` first: `oberon run --member tests/stack -lSystem` on macOS, and the same with `--release`. Status 0 means that it found nothing of a secret left on the stack after any call.
  `docs/CHECKS.md` gives the command for Linux.

[docs/CHECKS.md](docs/CHECKS.md) says how each of these was done and what was found. The tests are here and you can run them. The two tools that followed the machine
code are written in a language that is not public, so nobody outside can repeat that part today.

## Running the tests

```sh
git clone https://github.com/frogfishio/oberon-crypto.git
cd oberon-crypto
gritpack sync
oberon run --release --member tests
oberon run --release --member tests/seal
oberon run --release --member tests/mac
oberon run --release --member tests/password-box
oberon run --release --member tests/public-sign
oberon run --release --member tests/public-mlkem
```

Exit status 0 means that every test in the program passed. A failure names the line that failed. These six are a selection: every
folder that `gritpack-workspace.toml` lists runs the same way.

On macOS these six need no further flag. On Linux the programs need the C library, so build first and then start the program:
`oberon build --release --member tests/seal -o seal-test --crt -l c`, then `./seal-test`.

Three call the system itself and on macOS need `-lSystem` behind the command: `tests/stack`, `tests/constant-time` and `tests/public-constant-time`.

`tests/timing`, `tests/timing-heap`, `tests/password-memory`, `tests/random-script` and `tests/tools` are not in the workspace. `password-memory` and
`random-script` need the modules in `tests/host/memory` and `tests/host/entropy` in place of the ones in `src`; the others are the tools of
[docs/CHECKS.md](docs/CHECKS.md) and what they follow.

## Not supported

ML-KEM-512 and ML-KEM-1024, key files for ML-KEM, signing with ECDSA on P-384, signing and encryption with RSA, encrypted key files, key files for private ECDSA keys, certificates, SHA3-224 and SHA3-384, and hardware
acceleration. See [TODO.md](TODO.md).

## Licence

MIT, see [LICENSE](LICENSE).
