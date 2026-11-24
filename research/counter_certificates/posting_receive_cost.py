"""Detached receiver and matched lossless wires for timing native posting append witnesses."""

from io import BytesIO
import lzma
import zlib

import zstandard
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from length_hidden_append import check_suffix, read as read_lha
from monotone_graph import Reader
from optimal_posting_guards import entails, pair, read_peaks
from ordinal_posting_guards import entails as ordinal_entails, possible_heights
from ordered_positions import geometry
from packed_digit_runs import require
from request_dictionary_transport import brotli
from reusable_posting_controls import fixed_horizon_shape, known_frontier
from streamed_brotli_input import BrotliInput
from universal_posting_append import Continuation, insert, open_old
from vindex_cardinality import measured, spine
from vindex_history import fold, leaf


LIMIT = 1 << 23
CODECS = ('plain', 'zstd9', 'deflate9', 'brotli11', 'zstd22', 'xz9')
ZSTD = zstandard.ZstdDecompressor()


def wrap(packet, codec):
    if codec == 'empty':
        require(not packet, 'nonempty source packet')
        return b''
    if codec == 'plain':
        data = packet
    elif codec.startswith('zstd'):
        data = zstandard.ZstdCompressor(level=int(codec[4:])).compress(packet)
    elif codec == 'deflate9':
        data = zlib.compress(packet, 9)
    elif codec == 'brotli11':
        data = brotli(packet, b'')
    else:
        require(codec == 'xz9', 'unknown encoder')
        data = lzma.compress(packet, preset=9)
    return bytes([CODECS.index(codec)]) + data


def transports(packet):
    return [(wrap(packet, c), c) for c in (CODECS if packet else ('empty',))]


def unpack(wire):
    if not wire:
        return b''
    require(len(wire) <= LIMIT + 1, 'oversized transport')
    tag, data = wire[0], wire[1:]
    if tag == 0:
        return data
    if tag in (1, 4):
        require(0 <= zstandard.frame_content_size(data) <= LIMIT, 'invalid cold zstd frame size')
        return ZSTD.decompress(data, allow_extra_data=False)
    if tag == 2:
        d = zlib.decompressobj()
        out = d.decompress(data, LIMIT + 1)
        require(len(out) <= LIMIT and d.eof and not d.unused_data, 'invalid cold deflate frame')
        return out
    if tag == 3:
        out = bytearray()
        chunk = bytearray(min(8192, max(64, 4 * len(data))))
        with BrotliInput(BytesIO(data)) as src:
            while count := src.readinto(chunk):
                out.extend(memoryview(chunk)[:count])
                require(len(out) <= LIMIT, 'oversized cold Brotli frame')
        return bytes(out)
    require(tag == 5, 'unknown lossless codec')
    d = lzma.LZMADecompressor(memlimit=1 << 28)
    out = d.decompress(data, max_length=LIMIT + 1)
    require(len(out) <= LIMIT and d.eof and not d.unused_data, 'invalid cold XZ frame')
    return out


def ef_positions(src, end):
    n = natural(src)
    require(0 < n <= end, 'impossible EF count')
    width, low_bytes, upper_bits = geometry(0, end, n)
    buf = memoryview(src.data)[src.at:]
    require(len(buf) == low_bytes + (upper_bits + 7) // 8, 'wrong EF length')
    src.at = len(src.data)
    mask = (1 << width) - 1
    filled = cursor = pending = index = 0
    prev = -1
    for j, byte in enumerate(buf[low_bytes:]):
        while byte:
            bit = byte & -byte
            at = j * 8 + bit.bit_length() - 1
            require(at < upper_bits and index < n, 'invalid EF high bit')
            while filled < width:
                require(cursor < low_bytes, 'incomplete EF low field')
                pending |= buf[cursor] << filled
                cursor += 1
                filled += 8
            value = ((at - index) << width) + (pending & mask)
            require(prev < value < end, 'invalid EF value')
            yield value
            index += 1
            prev = value
            pending >>= width
            filled -= width
            byte ^= bit
    require(index == n and cursor == low_bytes and not pending, 'incomplete or noncanonical EF')


def literal_seed(form, src, root, end):
    stack = []
    if form == b'EFA1':
        for value in ef_positions(src, end):
            insert(stack, value)
    else:
        prev = -1
        while src.at < len(src.data):
            start = prev + 1 + natural(src)
            count = 1 + natural(src) if form == b'RUN1' else 1
            require(start + count <= end, 'position beyond old source')
            for value in range(start, start + count):
                insert(stack, value)
            prev = start + count - 1
    src.done()
    require(stack and fold([value for _, value in stack]) == root, 'changed literal old history')
    return Continuation(0, end, root, None, stack)


def typed_seed(form, src, root, end):
    if form == b'UPA1':
        last, m = natural(src), src.number(1)
        require(last < end and m <= last.bit_length(), 'unlicensed old peak count')
        peaks, guards, positions = read_peaks(src, m, 0, last)
        shape = possible_heights(guards, 0, last, positions)
        require(shape is not None, 'inconsistent original geometry')
        hs, fixed = shape
        tail, cap = 0, None
        for h, exact in reversed(list(zip(hs, fixed, strict=True))):
            if not exact:
                cap = (1 << h) - tail - 1
                break
            tail += 1 << h
    else:
        require(form in (b'CNT1', b'GCT1', b'NCT1'), 'unknown count certificate')
        n, last = natural(src), natural(src)
        require(0 < n <= last + 1 and last < end, 'invalid claimed count')
        hs, cap = spine(n), None
        if form == b'CNT1':
            peaks = []
            chosen = measured(hs)
            prev = -1
            for h in hs:
                if h not in chosen:
                    peaks.append(src.take(32))
                    continue
                pos = natural(src)
                require(prev < pos < last, 'invalid typed ordinal')
                prev = pos
                node = leaf(pos)
                for _ in range(h):
                    node = TreeHash.join(src.take(32), node)
                peaks.append(node)
            src.done()
        else:
            peaks, guards, positions = read_peaks(src, len(hs), 0, last)
            needs = [('equal', h) for h in hs]
            ok = ordinal_entails(guards, needs, 0, last, positions) if form == b'NCT1' else entails(guards, needs)
            require(ok, 'unproven old count')
    # Inserting just the old last leaf applies exactly the trailing joins of the old right fold.
    # Validate that normalized frontier once, avoiding a second leaf hash and repeated joins.
    stack = list(zip(hs, peaks, strict=True))
    insert(stack, last)
    require(fold([value for _, value in stack]) == root, 'unbound old root')
    return Continuation(0, end, root, cap, stack)


def receive(root, end, releases, mode, wire, held_count=None):
    """Reconstruct every held native head using only this wire, approved suffixes and old pin."""
    require(mode in ('each', 'fixed', 'known', 'stock-upa', 'upa', 'counted', 'packed'), 'unknown receiver mode')
    data = unpack(wire)
    k = sum(len(values) for _, values, _ in releases)
    max_words = 1
    if mode == 'each':
        positive_dates = sum(bool(values) for _, values, _ in releases)
        src = Reader(data)
        for stop, suffix, expected in releases:
            if suffix:
                packet = src.take(natural(src)) if positive_dates > 1 else src.take(len(data))
                if packet.startswith(b'LHA2'):
                    root = read_lha(root, 0, end, stop, suffix, packet)
                else:
                    check_suffix(root, 0, end, stop, suffix, b'')
                    old, fresh = pair(0, end, suffix, packet)
                    require(old == root, 'wrong previous root in fixed-date proof')
                    root = fresh
            require(root == expected, 'changed genuine historical head')
            end = stop
        src.done()
        return root, max_words
    if mode == 'known':
        seed = known_frontier(root, held_count, data)
        state = Continuation(0, end, root, None, list(seed.stack))
    elif mode == 'fixed':
        state = fixed_horizon_shape(root, end, k, data).resume()
    elif mode == 'stock-upa':
        state = open_old(root, 0, end, data).resume()
    else:
        src = Reader(data)
        form = src.take(4)
        if mode == 'packed':
            require(form in (b'GAP1', b'RUN1', b'EFA1'), 'expected explicit original positions')
            state = literal_seed(form, src, root, end)
        else:
            require(mode == 'counted' or form == b'UPA1', 'expected universal source evidence')
            state = typed_seed(form, src, root, end)
            if mode == 'counted':
                require(state.remaining is None, 'unproven exact old count')
    max_words = max(max_words, len(state.stack))
    for stop, values, expected in releases:
        root = state.advance(stop, values)
        require(expected == root, 'different genuine historical head')
        max_words = max(max_words, len(state.stack))
    return root, max_words


def dates_frame(packets):
    if len(packets) == 1:
        return packets[0]
    return b''.join(varint(len(p)) + p for p in packets)
