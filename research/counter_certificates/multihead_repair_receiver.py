"""Read historical cache-repair, literal-correction or complete-replay packets against a local issuance calendar."""

import argparse
from hashlib import sha256
import lzma
from pathlib import Path
from struct import pack, unpack_from
import sys

import zstandard

from check_shared_window_genesis import config
import component_rs_repair as rs
import external_prefix_caps as caps
from licensed_record_projection import read_positions
from multihead_pascal_service import JointOrigin, extract
from packed_digit_runs import require
from public_repair_service import open_sheet, restored, unwire, wire
from request_dictionary_transport import brotli
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions

LIMIT = 1 << 28


def best_transport(obj):
    data = caps.encode(obj)
    length = pack('>I', len(data))
    choices = {'plain/zstd12': wire(obj),
               'zstd22': b'RZ1' + zstandard.ZstdCompressor(level=22).compress(data),
               'brotli11': b'MB1' + length + brotli(data, b''),
               'xz9': b'MX1' + length + lzma.compress(data, preset=9)}
    name = min(choices, key=lambda k: len(choices[k]))
    return choices[name], name


def transport(packet):
    if packet[:3] not in (b'MB1', b'MX1'):
        return unwire(packet)
    require(len(packet) >= 7, 'incomplete multicast frame')
    size = unpack_from('>I', packet, 3)[0]
    require(size <= LIMIT, 'oversized multicast body')
    if packet[:3] == b'MB1':
        body = brotli(packet[7:], b'', size)
    else:
        reader = lzma.LZMADecompressor(memlimit=1 << 28)
        body = reader.decompress(packet[7:], max_length=size+1)
        require(reader.eof and not reader.unused_data, 'truncated or trailing compressed bytes')
    require(len(body) == size, 'wrong multicast body size')
    return caps.decode(body)


def local_cache(cache, n):
    obj = caps.decode(cache)
    require(type(obj) is list and len(obj) == 4 and obj[0] == b'HRcache1' and
            type(obj[1]) is int and obj[1] == n and type(obj[2]) is bytes and type(obj[3]) is list,
            'wrong local cache')
    ids = sorted(read_positions(n, obj[2]))
    require(len(ids) == len(obj[3]) and all(type(v) is bytes for v in obj[3]), 'incomplete cache')
    bodies = dict(zip(ids, obj[3], strict=True))
    return [bodies.get(i, b'') for i in range(n)], set(range(n)) - bodies.keys()


def corrected(body, scope, n, guess, holes):
    require(type(body) is list and len(body) == 3 and type(body[0]) is bytes, 'invalid literal repair')
    ids = sorted(read_positions(scope, body[0]))
    require(holes.issubset(ids), 'literal correction omits erased records')
    rows = genesis.records(body[2], body[1], len(ids))
    result = guess.copy()
    for i, record in zip(ids, rows, strict=True):
        if i < n:
            result[i] = record
    return result


def read(case, role, dates, n, questions, packet, cache, errors):
    require(type(dates) is list and dates and all(type(k) is int and k > 0 for k in dates)
            and dates == sorted(set(dates)) and type(n) is int and n in dates, 'invalid installed issuance calendar')
    _, trust, _, wasm, reader, verifier = config(case)
    obj = transport(packet)
    require(type(obj) is list and len(obj) == 4, 'unknown multicast repair')
    tag, claimed, body, origin = obj
    idx = dates.index(n)
    if tag == b'HCsolo01':
        require(type(claimed) is int and claimed == n, 'different intended recipient')
        signal = origin
    else:
        require(claimed == dates and all(type(k) is int for k in claimed)
                and type(origin) is list and len(origin) == 2, 'unrecognized release schedule')
        signal = JointOrigin(trust.origin, dates, *origin, verifier).at(n)

    if tag == b'HCbatch1' and type(body) is list and len(body) == 3 and body[0] == 'full':
        rows = genesis.records(body[2], body[1], dates[-1])[:n]
    else:
        guess, holes = local_cache(cache, n)
        if tag in (b'HQmult01', b'HRcomu01'):
            require(type(body) is list and len(body) == 3 and type(body[1]) is list, 'bad public profile list')
            if tag == b'HQmult01':
                count, extent, sheet = extract(body, idx)
                require(count == n, 'different selected release')
                rows, work = restored(guess, holes, errors, sheet)
                require(work['extent_words'] == extent, 'different recovered flattened extent')
            else:
                rows, _ = rs.repair(body, idx, guess, holes, errors)
            require([p[0] for p in body[1]] == dates, 'profile schedule differs from application')
        elif tag in (b'HCbatch1', b'HCsolo01'):
            require(type(body) is list and len(body) == 2, 'invalid comparison arm')
            mode, value = body
            if mode == 'sheets':
                require(type(value) is list and len(value) == len(dates), 'incomplete independent sheet set')
                value = value[idx]
            if mode in ('sheets', 'sheet'):
                sheet = open_sheet(value, n)
                require(not sheet['raw'] and 'payload' in sheet, 'wrong raw repair sheet')
                rows, _ = restored(guess, holes, errors, sheet)
            else:
                require(mode == 'patch', 'unknown literal correction')
                rows = corrected(value, dates[-1] if tag == b'HCbatch1' else n, n, guess, holes)
        else:
            raise ValueError('unknown original replay format')
    return genesis.read_rows(trust, role, dates[:idx+1], questions, signal, rows, reader, wasm, verifier,
                             through_terminal=True, transport_batch=256)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('case', choices=('go', 'sabre'))
    p.add_argument('role', choices=('ordinary', 'grouped'))
    p.add_argument('end', type=int)
    p.add_argument('calendar', type=Path)
    p.add_argument('request', type=Path)
    p.add_argument('packet', type=Path)
    p.add_argument('--cache', type=Path)
    p.add_argument('--errors', type=int, default=1)
    args = p.parse_args()
    q = read_questions(codec.decode(args.request.read_bytes()))
    result, _ = read(args.case, args.role, caps.decode(args.calendar.read_bytes()), args.end, q,
                     args.packet.read_bytes(), args.cache.read_bytes() if args.cache else None, args.errors)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in result]))
