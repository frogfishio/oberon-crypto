# Limits

What a caller can run into comes first, then the other numbers of our own, which nobody meets, and last what a standard fixes, one heading for each. Every limit is checked before the
work starts, and the answer is a status. On failure the output stays as it was, or is all zero where the procedure says so. The numbers under "Value" are those in the code.

## memory-for-passwords
- Value: 262144
- Why: KiB, which are 256 MiB. Whoever stores or sends a text or message chooses its cost, and the reader pays. It is four times the default of `PasswordBox` and
  the second recommendation of RFC 9106. The number was chosen, not measured.
- At the limit: `TooLarge` before any memory is taken. The first recommendation of RFC 9106, 2 GiB, is out of reach.

## work-for-passwords
- Value: 1048576, 64 lanes, 32 for the block of scrypt, 1024, 8
- Why: the first is the KiB that all passes together may write. The reason is the same as for the memory, for time: about 5 to 6 seconds on an Apple M1 that did
  other work, too, and longer on a slower computer. Chosen. A block of scrypt that is given as 32 has 1024 numbers, and 8 of the units of scrypt are one KiB.
- At the limit: `TooLarge` before any memory is taken.

## defaults-for-passwords
- Value: 19456, 2 passes, 65536, 3 passes, 4 lanes
- Why: a password is checked at each login, so `Password` begins with the least that the OWASP Password Storage Cheat Sheet advises: 19456 KiB, 2 passes and 1 lane.
  `PasswordBox` is opened seldom, and others can try passwords on it for years. It takes the second recommendation of RFC 9106: 65536 KiB, 3 passes and 4 lanes.
- At the limit: `NeedsRehash` is TRUE for a text with less than the first. The simple calls of `PasswordBox` open a message of up to 262144 KiB that
  writes at most 3 times as much in all its passes, and give `TooLarge` for more. The calls that end in `With` take your own numbers.

## stored-password
- Value: 256 characters, 64 bytes of salt, 16, 32, 4294967296
- Why: the text that `HashPassword` writes has fewer than 110 characters, with a salt of 16 bytes and a hash of 32, the sizes that RFC 9106 advises. A longer one was not made by a common
  program. A number in the text is read up to 4294967296, which is more than any cost allows, so that it cannot overflow.
- At the limit: `Syntax`, or `Unsupported` for a hash of another size.

## format-of-a-password-box
- Value: 16 bytes of salt, 64, 32, 31, 3
- Why: Argon2id gives 64 bytes, of which 32 are the key and 32 are stored to tell a wrong password early. These have the bytes 0 to 31. Each number of the cost stands in 4 bytes, 0 to 3.
- At the limit: `Syntax` for a message that is cut short.

## iterations-of-pbkdf2
- Value: 100000000
- Why: the number often comes from a file that somebody else wrote. This one takes minutes and is over a hundred times what is advised today. Chosen.
- At the limit: `TooLarge`.

## associated-data-of-aes-gcm
- Value: 1152921504606846975 bytes
- Why: this is half of what NIST SP 800-38D allows, because the standard writes the number of bits as 64 bits without a sign and an INTEGER has one.
- At the limit: `TooLarge`.

## random-bytes
- Value: 16777216
- Why: `Random.Bytes` takes the memory for its result at once, and a count that was computed wrongly must not take all there is. Chosen.
- At the limit: `TooLarge`. `Fill` takes an array of any size.

## key-file
- Value: 2048 bytes
- Why: `Keys` reads the whole file into an array on the stack. An RSA public key of 8192 bits, the largest that is taken, needs less than that in PEM.
- At the limit: `TooLarge`.

## rsa
- Value: 2048 bits, 8192 bits, 65537, 256 bytes, 1024 bytes, 4 bytes
- Why: NIST SP 800-131A allows nothing shorter than 2048 bits, which are 256 bytes. The time grows with the square of the length, and a stranger chooses the key, so 8192 bits, 1024 bytes, are
  the most. Small exponents made forgeries possible in programs that checked the padding badly, so 65537 is the least; no common program makes a larger one than 4 bytes hold.
- At the limit: `InvalidKey`.

## key-of-hmac
- Value: 16 bytes
- Why: a shorter key can be guessed. NIST SP 800-131A asks for at least 112 bits.
- At the limit: `InvalidKey`. `LoadShortKey` takes any key of at least one byte, for protocols that dictate it.

## chunk-of-a-sealed-file
- Value: 65536 bytes
- Why: the payload of the age file format has this size, and `SealedFile` follows it.
- At the limit: nothing happens. `Add` takes pieces of any size and gives out whole chunks.

## blocks-for-copying
- Value: 1024 bytes, 256 bytes, 4 bytes
- Why: a value of type STRING or BYTES goes through an array on the stack block by block. One character of a text takes up to 4 bytes of UTF-8, which must still fit.
- At the limit: nothing happens. The next block begins.

## tries-for-a-nonce
- Value: 4, 32
- Why: ECDSA makes its nonce of 32 bytes as RFC 6979 says, and throws away one that is too large. On P-256 that happens once in about 4294967296 times. All 4 are always made, so that the time does not
  tell how many were needed.
- At the limit: `Sign` gives `Unavailable` and no signature. Four in a row are too large once in about 2 to the 128th times.

## zeroed-stack
- Value: 10240 bytes, 65536 bytes, 20480 bytes, 64 bytes
- Why: so much of the stack is zeroed after a call that handles a secret, 10 KiB or 84. The deepest call was measured, and a fifth is added: `docs/CHECKS.md` tells how. The 84 are
  two blocks because this compiler puts more than 65536 bytes of variables on the heap, on every system. The language does not promise this limit; `tests/stack` checks that the zeros
  go deep enough. The 64 lie over the seams between the others.
- At the limit: nothing a caller can meet, but the stack must have this room.

## work-space
- Value: 2, 3, 4, 5, 7, 8, 11, 12, 14, 16, 21, 32, 53, 64, 90, 128, 129, 1100, 4096, 8192, 9223372036854775807
- Why: AES works on 64 bytes at a time in 8 sets of bits, with up to 14 rounds. The numbers of the curves have up to 12 parts of 32 bits, those of Poly1305 have parts of 26 bits, and five steps of a division by
  Newton give 32 bits. Argon2id and scrypt take memory in pages of 8192 numbers, 64 blocks of Argon2id each, and 4096 pages are the 262144 KiB above. BLAKE3 keeps one value for each doubling of its 1024 bytes: 53 reach the most that an
  INTEGER counts, 9223372036854775807, which is also the largest number that `Random` draws from 8 bytes. `SecretBox` reads 32 bytes ahead when the text moves up in its own array. A digest of 64 bytes in hexadecimal
  has 128 digits and a 0 at its end, an INTEGER up to 20, and a hash in base64 fewer than 90. An RSA key of 8192 bits in DER has less than 1100 bytes.
- At the limit: nothing a caller can meet.

# Fixed by a standard

The numbers below are not ours: the sizes of keys, nonces and digests, the longest input, and the rounds, words and tables inside each algorithm. With any other number no other
program would agree. A caller meets only what stands at "At the limit".

## sha-1
- Value: 5, 7, 15, 20, 56, 64, 79, 80, 2305843009213693951
- Why: FIPS 180-4. The length in bits stands in 64 bits, so 2305843009213693951 bytes are the most.
- At the limit: `TooLarge` for more bytes.

## sha-2
- Value: 7, 8, 15, 28, 32, 48, 56, 63, 64, 79, 80, 112, 119, 128, 2305843009213693951, 9223372036854775807
- Why: FIPS 180-4. SHA-224 and SHA-256 take up to 2305843009213693951 bytes. The others take more than 9223372036854775807, but an INTEGER cannot count more.
- At the limit: `TooLarge` for more bytes.

## sha-3
- Value: 4, 5, 20, 23, 24, 25, 32, 64, 9223372036854775807
- Why: FIPS 202 has no longest input. An INTEGER cannot count more than 9223372036854775807 bytes.
- At the limit: `TooLarge` for more bytes.

## blake2
- Value: 7, 8, 9, 10, 11, 15, 16, 32, 64, 128, 159, 160, 9223372036854775807
- Why: RFC 7693. A key has up to 64 bytes for BLAKE2b and 32 for BLAKE2s. An INTEGER cannot count more than 9223372036854775807 bytes.
- At the limit: `InvalidKey` for a longer key, `TooLarge` for more bytes.

## blake3
- Value: 3, 7, 8, 15, 16, 31, 32, 64, 9223372036854775807
- Why: the BLAKE3 paper of O'Connor, Aumasson, Neves and Wilcox-O'Hearn. A key has 32 bytes. An INTEGER cannot count more than 9223372036854775807 bytes.
- At the limit: `InvalidKey` for a key of another length, `TooLarge` for more bytes.

## hmac
- Value: 64, 128
- Why: RFC 2104 with the blocks of FIPS 180-4: 64 bytes for SHA-256, 128 for SHA-384 and SHA-512.
- At the limit: nothing happens. A longer key is hashed first, as the RFC says.

## hkdf
- Value: 255
- Why: RFC 5869 counts the digests of the output in one byte. 255 of them are 8160, 12240 and 16320 bytes with SHA-256, SHA-384 and SHA-512.
- At the limit: `TooLarge`.

## pbkdf2
- Value: 3, 4
- Why: RFC 8018 writes the number of each block in 4 bytes, 0 to 3.
- At the limit: nothing a caller can meet. More blocks than that counts are an array of over 128 GB.

## argon2id
- Value: 2, 3, 4, 7, 8, 31, 72, 1024
- Why: RFC 9106 asks for at least 8 bytes of salt, 4 of output, and 8 KiB of memory for each lane, and fixes the blocks of 1024 bytes and the four slices of a pass.
- At the limit: `InvalidRange`.

## scrypt
- Value: 2, 3, 4, 15, 16, 32
- Why: RFC 7914. `n` is a power of 2 and at least 2.
- At the limit: `InvalidRange`.

## aes-gcm
- Value: 3, 7, 11, 12, 16, 240, 255, 68719476704
- Why: FIPS 197 and NIST SP 800-38D. One text has at most 68719476704 bytes, because beyond them the key stream would repeat. A nonce of 12 bytes is used as it is, any other is hashed.
- At the limit: `TooLarge` for a longer text, `InvalidKey` for a key of another length than 16 or 32 bytes.

## chacha20-poly1305
- Value: 3, 7, 10, 11, 12, 15, 16, 20, 24, 31, 32, 64, 274877906880, 9223372036854775807
- Why: RFC 8439, and the draft draft-irtf-cfrg-xchacha for nonces of 24 bytes. One text has at most 274877906880 bytes, because beyond them the key stream would repeat. An INTEGER cannot count more than
  9223372036854775807 bytes of associated data.
- At the limit: `TooLarge` for a longer text, `InvalidKey` for a key of another length than 32 bytes.

## age-payload
- Value: 2, 7, 12, 16
- Why: the payload of the age file format has 16 random bytes in front, and a nonce of 12 bytes for each chunk: the number of the chunk in 11 and a mark for the last in one.
- At the limit: nothing a caller can meet.

## x25519-and-ed25519
- Value: 3, 32, 64, 65
- Why: RFC 7748 and RFC 8032. A key has 32 bytes and a signature 64. A private key of Ed25519 is kept with its public one and a mark.
- At the limit: `InvalidKey` for a key of another length.

## p-256-and-p-384
- Value: 8, 32, 48, 64, 65, 72, 96, 97, 104
- Why: FIPS 186-5, RFC 6979 and SEC 1. A number has 32 or 48 bytes, a public key 65 or 97. A signature has 64 or 96 bytes as two numbers, and at most 72 or 104 in DER.
- At the limit: `InvalidKey` for a key of another length, `NoSpace` for an array that is too small for a signature.

## ml-kem
- Value: 2, 6, 8, 12, 31, 32, 64, 127, 128, 168, 256, 272, 384, 1088, 1184, 1536, 1568, 2400, 3329
- Why: FIPS 203. For ML-KEM-768 a seed has 64 bytes, a public key 1184, a private one 2400 and a ciphertext 1088. 168 bytes are a block of SHAKE128.
- At the limit: `InvalidKey` for a key and `InvalidRange` for a ciphertext of another length.

## rsa-signatures
- Value: 2, 18, 19, 136
- Why: RFC 8017 fixes the padding. The name of the hash in front of the digest has 19 bytes, 0 to 18.
- At the limit: `NotAuthentic` for a signature with another padding.

## pem-and-der
- Value: 2, 3, 8, 9, 11, 32, 44, 48, 65, 97, 128
- Why: RFC 7468, RFC 5958, RFC 8410 and X.690 fix the frame around a key, the four characters of PEM for three bytes, and how a length from 128 on is written.
- At the limit: `Syntax` for a file with another frame.

## base64
- Value: 6, 8
- Why: RFC 4648. One character of a stored password holds 6 of the 8 bits of a byte.
- At the limit: `Syntax` for a text that ends in the middle of a byte.

## getentropy
- Value: 256
- Why: POSIX lets one call of this function of the system give at most 256 bytes.
- At the limit: nothing happens. The next call follows.
