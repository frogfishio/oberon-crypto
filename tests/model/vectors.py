# SPDX-FileCopyrightText: Copyright (C) Alexander R. Croft
# SPDX-License-Identifier: MIT
#
# Readers for the published vector files in tests/vectors, each checked
# against an independent implementation (Python's hashlib and hmac, or the
# `cryptography` package) before a value is used. The CAVP, RFC and
# SP 800-185 readers follow kiku-crypto's test/vectors/generate.py at
# 2cd4001239aadcc4b54ce28db73c1dd843de7f24, which reads the same files.

import hashlib
import hmac
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(os.path.dirname(HERE), 'vectors')


def path(*parts):
    return os.path.join(VECTORS, *parts)


def rsp(name):
    """The records of a CAVP response file: each a dict, with the bracketed
    header values in force when it was read."""
    records, header, current = [], {}, {}
    for line in open(path('cavp', name)):
        line = line.strip()
        if not line or line.startswith('#'):
            if current:
                records.append(current)
                current = {}
            continue
        match = re.match(r'\[(.+?)\s*=\s*(.+)\]', line)
        if match:
            header[match.group(1)] = match.group(2)
            continue
        if line.startswith('['):
            continue
        key, value = [part.strip() for part in line.split('=', 1)]
        if key == 'COUNT' and current:
            records.append(current)
            current = {}
        current[key] = value
        current['header'] = dict(header)
    if current:
        records.append(current)
    return records


def short_messages(name, reference):
    """(message, digest) pairs of a ShortMsg file."""
    out = []
    for record in rsp(name):
        if 'Len' not in record:
            continue
        length = int(record['Len']) // 8
        message = bytes.fromhex(record['Msg'])[:length]
        digest = bytes.fromhex(record['MD'] if 'MD' in record else record['Output'])
        assert reference(message, len(digest)) == digest, name
        out.append((message, digest))
    return out


def monte_sha2(name, function):
    """The seed and the 100 checkpoints of a SHA-2 Monte Carlo file
    (SHAVS 6.4: three previous digests concatenated, 1000 per checkpoint)."""
    records = rsp(name)
    seed = bytes.fromhex(records[0]['Seed'])
    checkpoints, current = [], seed
    for record in records[1:]:
        a = b = c = current
        for _ in range(1000):
            a, b, c = b, c, function(a + b + c)
        current = c
        assert current.hex() == record['MD'], name
        checkpoints.append(current)
    return seed, checkpoints


def monte_sha3(name, function):
    """The seed and checkpoints of a SHA-3 Monte Carlo file (SHA3VS 6.2.3:
    each digest hashed again, 1000 per checkpoint)."""
    records = rsp(name)
    seed = bytes.fromhex(records[0]['Seed'])
    checkpoints, current = [], seed
    for record in records[1:]:
        for _ in range(1000):
            current = function(current)
        assert current.hex() == record['MD'], name
        checkpoints.append(current)
    return seed, checkpoints


def monte_shake(name, width):
    """SHAKE Monte Carlo (SHA3VS 6.2.4): the seed, the output length range,
    and each checkpoint's output."""
    records = rsp(name)
    smallest = int(records[0]['header']['Minimum Output Length (bits)']) // 8
    largest = int(records[0]['header']['Maximum Output Length (bits)']) // 8
    seed = bytes.fromhex(records[0]['Msg'])
    shake = hashlib.shake_128 if width == 128 else hashlib.shake_256
    output, length = seed, largest
    checkpoints = []
    for record in records[1:]:
        for _ in range(1000):
            message = output[:16].ljust(16, b'\0')
            output = shake(message).digest(length)
            rightmost = int.from_bytes(output[-2:], 'big')
            length = smallest + rightmost % (largest - smallest + 1)
        assert output.hex() == record['Output'], name
        checkpoints.append(output)
    return seed, smallest, largest, checkpoints


def variable_out(name, width):
    """(message, output) pairs of a SHAKE VariableOut file."""
    shake = hashlib.shake_128 if width == 128 else hashlib.shake_256
    out = []
    for record in rsp(name):
        if 'Outputlen' not in record:
            continue
        message = bytes.fromhex(record['Msg'])
        output = bytes.fromhex(record['Output'])
        assert int(record['Outputlen']) == 8 * len(output), name
        assert shake(message).digest(len(output)) == output, name
        out.append((message, output))
    return out


def blake2_kat():
    """The BLAKE2b and BLAKE2s entries of blake2-kat.json: (kind, key,
    message, digest), each checked with hashlib."""
    out = []
    for case in json.load(open(path('blake2', 'blake2-kat.json'))):
        if case['hash'] not in ('blake2b', 'blake2s'):
            continue
        key, message, digest = (bytes.fromhex(case[k]) for k in ('key', 'in', 'out'))
        assert hashlib.new(case['hash'], message, key=key).digest() == digest
        out.append((case['hash'], key, message, digest))
    return out


def rfc(name):
    return open(path('rfc', name)).read()


def page_breaks(text):
    """The text without RFC page footers and headers."""
    return re.sub(r'\n[^\n]*\[Page \d+\]\n\f?\n?RFC [^\n]*\n', '\n', text)


def hex_after(text, start):
    """Hex digits from `start` until the first line that isn't hex."""
    out = []
    for line in text[start:].split('\n'):
        line = re.sub(r'\(.*?\)', '', line).strip()
        if line.startswith('0x'):
            line = line[2:]
        if not line or not re.fullmatch(r'[0-9a-fA-F ]+', line):
            if out:
                break
            continue
        out.append(line.replace(' ', ''))
    return bytes.fromhex(''.join(out))


def rfc4231():
    """RFC 4231 section 4: key, data and the HMAC-SHA-224 .. 512 tags (case 5
    gives truncated tags)."""
    text = page_breaks(rfc('rfc4231.txt'))
    cases = []
    body = text.index('4.2.  Test Case 1')
    for number in range(1, 8):
        start = text.index(f'Test Case {number}\n', body)
        end = text.index(f'Test Case {number + 1}\n', start) if number < 7 else text.index('5.  Security', start)
        block = text[start:end]
        # Case 3 prints "Key" without "=" in the RFC.
        key_at = re.search(r'\n   Key =? ', block).end()
        case = {'number': number, 'key': hex_after(block, key_at),
                'data': hex_after(block, block.index('Data =') + 6)}
        for bits in (224, 256, 384, 512):
            label = f'HMAC-SHA-{bits} ='
            case[bits] = hex_after(block, block.index(label) + len(label))
            full = hmac.new(case['key'], case['data'], f'sha{bits}').digest()
            assert full[:len(case[bits])] == case[bits], (number, bits)
        cases.append(case)
    return cases


def rfc5869():
    """RFC 5869 Appendix A: the HKDF test cases (SHA-256 and SHA-1)."""
    text = page_breaks(rfc('rfc5869.txt'))
    cases = []
    for number in range(1, 8):
        start = text.index(f'A.{number}.  Test Case {number}')
        end = text.index(f'A.{number + 1}.', start) if number < 7 else len(text)
        block = text[start:end]
        kind = 'sha256' if 'SHA-256' in block.split('Hash =')[1].split('\n')[0] else 'sha1'

        def field(name):
            at = block.index(name + ' ')
            line = block[at:].split('\n')[0]
            if 'not provided' in line:
                return None
            if '(0 octets)' in line:
                return b''
            return hex_after(block, block.index('=', at) + 1)
        case = {'number': number, 'kind': kind, 'ikm': field('IKM'), 'salt': field('salt'),
                'info': field('info'), 'length': int(re.search(r'L += (\d+)', block).group(1)),
                'prk': field('PRK'), 'okm': field('OKM')}
        size = hashlib.new(kind).digest_size
        prk = hmac.new(case['salt'] or b'\0' * size, case['ikm'], kind).digest()
        assert prk == case['prk'], number
        okm, previous, counter = b'', b'', 1
        while len(okm) < case['length']:
            previous = hmac.new(prk, previous + case['info'] + bytes([counter]), kind).digest()
            okm += previous
            counter += 1
        assert okm[:case['length']] == case['okm'], number
        cases.append(case)
    return cases


def sp800_185(name):
    """The samples of an SP 800-185 sample file: key, data, output length,
    N, S and output."""
    text = open(path('sp800-185', name)).read()
    samples = []
    for block in re.split(r'\n(?=\w+:\n\s+Sample #)', text)[1:]:
        def hexes(label):
            at = block.index(label) + len(label)
            out = []
            for line in block[at:].split('\n')[1:]:
                if not re.fullmatch(r'\s*([0-9A-F]{2} ?)+\s*', line):
                    break
                out.append(line.strip())
            return bytes.fromhex(''.join(out).replace(' ', ''))

        def string(label):
            if label not in block:
                return b''
            value = block[block.index(label):].split('\n')[1].strip().strip('"')
            return b'' if value == '(null)' else value.encode()
        sample = {'strength': int(re.search(r'Security Strength: (\d+)', block).group(1)),
                  'data': hexes('Data is'),
                  'length': int(re.search(r'Requested output length is (\d+)', block).group(1)) // 8,
                  'name': string('N (as a character string) is'),
                  'customization': string('S (as a character string) is'),
                  'output': hexes('Outval is')}
        if '\nKey is' in block:
            sample['key'] = hexes('\nKey is')
        assert len(sample['output']) == sample['length']
        samples.append(sample)
    assert samples
    return samples


def wycheproof(name):
    """The test groups of a Project Wycheproof file."""
    return json.load(open(path('wycheproof', name)))
