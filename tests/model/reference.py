# SPDX-FileCopyrightText: Copyright (C) Alexander R. Croft
# SPDX-License-Identifier: MIT
#
# Plain references for what Python's standard library and `cryptography`
# do not provide: cSHAKE and KMAC (SP 800-185) over a Keccak written from
# FIPS 202, and the ChaCha20 block and HChaCha20 written from RFC 8439 and
# draft-irtf-cfrg-xchacha. Each is checked where an independent
# implementation overlaps (SHA-3 and SHAKE against hashlib, the ChaCha20
# block against `cryptography`) and against the published samples where it
# does not (emit.py checks cSHAKE and KMAC against SP 800-185's).

import hashlib


def keccak_f(lanes):
    rounds = []
    r = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
            if r & 2:
                c |= 1 << ((1 << j) - 1)
        rounds.append(c)
    mask = (1 << 64) - 1

    def rol(v, n):
        n %= 64
        return ((v << n) | (v >> (64 - n))) & mask
    a = [[lanes[x + 5 * y] for y in range(5)] for x in range(5)]
    for rc in rounds:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        x, y = 1, 0
        b[0][0] = a[0][0]
        for t in range(24):
            b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], (t + 1) * (t + 2) // 2)
            x, y = y, (2 * x + 3 * y) % 5
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return [a[i % 5][i // 5] for i in range(25)]


def sponge(rate, data, domain, length):
    state = bytearray(200)
    padded = bytearray(data) + bytes([domain])
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    for at in range(0, len(padded), rate):
        for i in range(rate):
            state[i] ^= padded[at + i]
        lanes = keccak_f([int.from_bytes(state[8 * i:8 * i + 8], 'little') for i in range(25)])
        state = bytearray(b''.join(v.to_bytes(8, 'little') for v in lanes))
    out = bytearray()
    while True:
        out += state[:rate]
        if len(out) >= length:
            return bytes(out[:length])
        lanes = keccak_f([int.from_bytes(state[8 * i:8 * i + 8], 'little') for i in range(25)])
        state = bytearray(b''.join(v.to_bytes(8, 'little') for v in lanes))


def left_encode(x):
    n = max(1, (x.bit_length() + 7) // 8)
    return bytes([n]) + x.to_bytes(n, 'big')


def right_encode(x):
    n = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(n, 'big') + bytes([n])


def encode_string(s):
    return left_encode(8 * len(s)) + s


def bytepad(x, w):
    z = left_encode(w) + x
    return z + bytes(-len(z) % w)


def cshake(width, data, length, name=b'', customization=b''):
    rate = 200 - width // 4
    if not name and not customization:
        return sponge(rate, data, 0x1F, length)
    prefix = bytepad(encode_string(name) + encode_string(customization), rate)
    return sponge(rate, prefix + data, 0x04, length)


def kmac(width, key, data, length, customization=b'', xof=False):
    rate = 200 - width // 4
    body = bytepad(encode_string(key), rate) + data + right_encode(0 if xof else 8 * length)
    return cshake(width, body, length, b'KMAC', customization)


def check():
    for data in (b'', b'abc', bytes(range(200)) * 3):
        assert sponge(136, data, 0x06, 32) == hashlib.sha3_256(data).digest()
        assert sponge(72, data, 0x06, 64) == hashlib.sha3_512(data).digest()
        assert cshake(128, data, 300) == hashlib.shake_128(data).digest(300)
        assert cshake(256, data, 300) == hashlib.shake_256(data).digest(300)


check()


def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _chacha_rounds(x):
    def quarter(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)
    for _ in range(10):
        quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14)


def _chacha_state(key, words):
    return ([0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
            + [int.from_bytes(key[4 * i:4 * i + 4], 'little') for i in range(8)] + words)


def chacha20_block(key, counter, nonce):
    """RFC 8439 2.3, checked against `cryptography` in check_chacha()."""
    state = _chacha_state(key, [counter] + [int.from_bytes(nonce[4 * i:4 * i + 4], 'little') for i in range(3)])
    x = list(state)
    _chacha_rounds(x)
    return b''.join(((a + b) & 0xFFFFFFFF).to_bytes(4, 'little') for a, b in zip(x, state))


def hchacha20(key, nonce):
    """draft-irtf-cfrg-xchacha 2.2."""
    x = _chacha_state(key, [int.from_bytes(nonce[4 * i:4 * i + 4], 'little') for i in range(4)])
    _chacha_rounds(x)
    return b''.join(v.to_bytes(4, 'little') for v in x[0:4] + x[12:16])


def check_chacha():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    key = bytes(range(32))
    nonce = bytes.fromhex('000000090000004a00000000')
    for counter in (0, 1, 2, 0xFFFFFFFF):
        stream = Cipher(algorithms.ChaCha20(key, counter.to_bytes(4, 'little') + nonce), None).encryptor()
        assert stream.update(bytes(64)) == chacha20_block(key, counter, nonce)
    # draft-irtf-cfrg-xchacha 2.2.1
    assert hchacha20(key, bytes.fromhex('000000090000004a0000000031415927')).hex() == \
        '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc'


check_chacha()
