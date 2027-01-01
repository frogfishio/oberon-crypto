# Limits

Every fixed number in this library is a size the standards fix: a block, a
word, a key, a nonce, a tag, a round count. Change one and the output stops
matching every other implementation. None bounds what a caller may pass:
messages, associated data, keys for HMAC and KMAC, and output lengths for
SHAKE and KMAC may be any length, up to the per-call limits below that the
standards themselves set.

## sha2
- Value: 5, 7, 8, 15, 56, 63, 64, 79, 80, 112, 128
- Why: FIPS 180-4 fixes SHA-224 and SHA-256 at 64-byte blocks of sixteen 32-bit words, eight chaining words and 64 rounds, and SHA-384, SHA-512 and SHA-512/256 at 128-byte blocks, eight 64-bit words and 80 rounds. The padding puts the message length in the last 8 (or 16) bytes of a block, from byte 56 (or 112). Five variants are offered.
- At the limit: a message of any length is hashed; the bit length is counted in 128 bits, so no message a program can hold reaches the 2^64 or 2^128-bit bound.

## keccak
- Value: 4, 5, 8, 24, 25, 200
- Why: FIPS 202 fixes Keccak-f[1600]: a 200-byte state of 25 lanes of 8 bytes in a 5 by 5 grid, and 24 rounds. Rates below 200 bytes follow from the capacity each function names.
- At the limit: any amount is absorbed and squeezed; Keccak.Start traps for a rate outside 1 to 199, a programming error.

## blake2
- Value: 7, 8, 9, 10, 11, 15, 16, 32, 64, 128
- Why: RFC 7693 fixes BLAKE2b at 128-byte blocks, eight 64-bit chaining words, 12 rounds and digests and keys up to 64 bytes, and BLAKE2s at 64-byte blocks, eight 32-bit words, 10 rounds and up to 32 bytes; the message schedule has ten rows of sixteen.
- At the limit: Hash.StartKeyed traps for a longer key or digest, a programming error; the byte count is 128 bits (BLAKE2b) or 64 bits (BLAKE2s), which no message a program holds reaches.

## blake3
- Value: 3, 7, 8, 15, 16, 32, 54, 64
- Why: the BLAKE3 specification 2.1 to 2.6 fixes a 32-byte key and chaining value of eight 32-bit words, 64-byte blocks of sixteen words, chunks of 16 blocks and 7 rounds, each taking the sixteen message words in its own order; four words of the initial value enter each compression. Its input is below 2^64 bytes, so below 2^54 chunks, and the complete subtrees waiting for a right sibling have at most 54 heights (5.4). 32 bytes is its default output length; every other length is offered.
- At the limit: a key of another length traps, a programming error; a message and an output of any length the specification allows are given. The chunk and output counters are 64 bits, and input of 2^64 bytes traps, which no program reaches.

## curve25519
- Value: 2, 3, 4, 5, 8, 9, 10, 17, 19, 20, 32, 40, 50, 64, 100, 256, 2251799813685247
- Why: RFC 8032 5.1 fixes the field modulo 2^255 - 19, the group order L = 2^252 + 27742317777372353535851937790883648493, the cofactor 8, 32-byte encodings of points and scalars, and scalars taken from 64-byte SHA-512 digests. The rest are the shape of the arithmetic, not a bound on a caller. An element is five limbs of 51 bits, 40 bytes. The fixed exponents of inversion and square roots are reached by 2, 3, 5, 10, 20, 50 and 100 squarings at a time. A scalar in progress is 19 limbs of 28 bits, 10 for 32 bytes, 5 of them for L - 2^252. A secret scalar is 64 digits of 4 bits with 8 multiples of the point; a public one is 256 bits in windows of 5, with 8 odd multiples.
- At the limit: every value of 32 or 64 bytes is reduced or refused as each procedure says. An array of another length traps, a programming error. Field25519.Small traps outside 0 to 2^51 - 1: it is for small public constants, and Load takes every other value.

## digest-and-block
- Value: 64, 144
- Why: the longest digest of the algorithms offered is 64 bytes (SHA-512, SHA3-512, BLAKE2b) and the longest block 144 bytes (SHA3-224's rate), so one Hash.State holds any of them.
- At the limit: every algorithm fits; Hash.Finish traps when the digest array is not exactly the algorithm's size, a programming error.

## kmac
- Value: 4
- Why: SP 800-185 4.3 fixes the function name N as the four bytes "KMAC".
- At the limit: nothing a caller passes is bounded by it.

## hkdf-output
- Value: 255
- Why: RFC 5869 2.3 limits one HKDF-Expand to 255 blocks of the digest length (8160 bytes for SHA-256), because the block counter is one byte.
- At the limit: Hkdf.Expand traps for a longer output, a programming error; derive further keys with another info.

## chacha20
- Value: 2, 3, 7, 10, 12, 15, 16, 32, 64, 4294967296
- Why: RFC 8439 2.3 fixes ChaCha20 at a 32-byte key, a 12-byte nonce, a 64-byte block of sixteen 32-bit words, 20 rounds as ten double rounds, and a 32-bit block counter (2^32 blocks); HChaCha20 takes a 16-byte nonce and gives words 0 to 3 and 12 to 15.
- At the limit: ChaCha20.XorPart traps rather than let the counter wrap and repeat keystream.

## poly1305
- Value: 4, 15, 16, 32, 40
- Why: RFC 8439 2.5 fixes Poly1305 at a 32-byte one-time key and 16-byte blocks and tags; the accumulator and r are five 26-bit limbs, kept as 40 bytes so that Wipe can clear them.
- At the limit: a message of any length is authenticated.

## aead-lengths
- Value: 3, 7, 9, 12, 15, 16, 24, 32, 274877906880, 68719476704
- Why: RFC 8439 2.8 fixes ChaCha20-Poly1305 at a 32-byte key, a 12-byte nonce, a 16-byte tag and at most 274,877,906,880 bytes under one nonce; draft-irtf-cfrg-xchacha 2 makes XChaCha20-Poly1305's nonce 24 bytes, of which HChaCha20 takes 16; SP 800-38D 5.2.1.1 and 8.2 give AES-GCM 12-byte nonces, 16-byte tags and at most 68,719,476,704 bytes ((2^32 - 2) blocks) under one nonce. RFC 8446 5.3 XORs the record number into the nonce's last 8 bytes. Other GCM nonce lengths are not offered: they pass through GHASH, where nonces collide sooner.
- At the limit: a longer text, or a nonce or key of another length, traps, a programming error; a sequence of 2^64 - 1 records traps rather than repeat a nonce.

## aes
- Value: 3, 6, 7, 8, 10, 14, 15, 16, 60, 240
- Why: FIPS 197 fixes AES at 16-byte blocks of 4 by 4 bytes and 8-bit S-box inputs, 10 rounds for a 16-byte key and 14 for a 32-byte key, a key schedule of up to 60 words (the AES-256 rule differs for keys over 6 words) and 10 round constants; the 15 round keys of 8 planes of 2 bytes take 240 bytes. AES-192 is not offered: no protocol this library serves needs it.
- At the limit: Aes.Start traps for a key of another length, a programming error.

## ghash
- Value: 16, 127
- Why: SP 800-38D 6.3 fixes GHASH over 16-byte blocks and a 128-bit multiplication, one step per bit.
- At the limit: data of any length is hashed.
