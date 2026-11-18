"""Exercise cold historical reads, detached CT payloads and the unchanged upstream page implementation."""

import argparse
from base64 import b64decode, b64encode
from bisect import bisect_left
from contextlib import contextmanager
from dataclasses import replace
import json
from pathlib import Path
import subprocess

from ct_cold_disclosure import TreeHash, visit
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
from vindex_history import Gateway, HEADER, OPEN, Page, U64, fold, leaf, verify_at_checkpoint, verify_positions


def directory(positions):
    tree = Directory(TreeHash, True)
    for position in positions:
        tree.append_leaf(leaf(position))
    return tree


class NarrowPages:
    def __init__(self, positions, capacity):
        self.positions, self.capacity = positions, capacity
        self.tree = directory(positions)
        self.root = self.tree.root()

    def fetch(self, cutoff):
        end = bisect_left(self.positions, cutoff)
        if not end:
            return None
        before = max(0, end-self.capacity(cutoff))
        prefix, start = [], 0
        for h in reversed(range(before.bit_length())):
            if before & 1 << h:
                prefix.append(b64encode(self.tree.layers[h][start >> h]))
                start += 1 << h
        meta = [HEADER, f'preceding {before}'.encode(), *prefix, b'']
        rows = [str(p).encode() for p in self.positions[before:end]]
        return b'\n'.join([*meta, *rows, b''])


class Meter:
    def __init__(self, fetch):
        self.source = fetch
        self.requests = self.positions = self.hashes = self.bytes = self.largest = 0

    def fetch(self, cutoff):
        body = self.source(cutoff)
        self.requests += 1
        if body is not None:
            header, rows = body.split(b'\n\n')
            count = rows.count(b'\n')
            self.positions += count
            self.hashes += header.count(b'\n')-1
            self.bytes += len(body)
            self.largest = max(self.largest, count)
        return body

    def totals(self):
        return dict(requests=self.requests, downloaded_positions=self.positions, downloaded_peak_hashes=self.hashes,
                    body_bytes=self.bytes, maximum_page=self.largest)


def check_query(gate, positions, low, high, latest):
    proof = gate.prove(low, high, latest)
    answer = verify_positions(gate.root, gate.start, gate.end, low, high, latest, proof)
    left, right = bisect_left(positions, low), bisect_left(positions, high)
    expected = tuple(positions[max(left, right-1) if latest else left:right])
    assert answer == expected
    assert len(proof.hidden) <= 2 * len(positions).bit_length()
    return proof


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('accepted inconsistent data')


def exhaustive():
    checks = 0
    for width in range(1, 8):
        for mask in range(1, 1 << width):
            start = U64-20 if mask % 2 else 17
            positions = tuple(start+j for j in range(width) if mask & (1 << j))
            for capability in (lambda x: 1, lambda x: x % 4+1):
                fixture = NarrowPages(positions, capability)
                gate = Gateway(fixture.fetch, start, start+width, fixture.root)
                for low in range(start, start+width+1):
                    for high in range(low, start+width+1):
                        for latest in (False, True):
                            check_query(gate, positions, low, high, latest)
                            checks += 1
    return checks


def payloads():
    blobs = [f'original record {i}'.encode() for i in range(77)]
    positions = (4, 8, 11, 13, 29, 41, 42, 44, 61, 75)
    fixture = NarrowPages(positions, lambda _: 2)
    gate = Gateway(fixture.fetch, 3, len(blobs), fixture.root)
    source = Directory(TreeHash, True)
    for blob in blobs:
        source.append_leaf(TreeHash.leaf(blob))
    head = source.at(len(blobs))
    checks = 0
    for pin in range(3, len(blobs)+1):
        cut = source.at(pin)
        consistency = consistency_path(head, pin)
        for low in (3, (3+pin)//2):
            for latest in (False, True):
                proof = check_query(gate, positions, low, pin, latest)
                wanted = tuple(p for p in positions if low <= p < pin)
                wanted = wanted[-1:] if latest else wanted
                records, hidden = tuple(blobs[p] for p in wanted), []
                if wanted:
                    visit(pin, [(p, p+1) for p in wanted], lambda s, k: hidden.append(cut.subroot(s, k)),
                          lambda _: None, lambda a, b: None)
                args = (fixture.root, 3, head.n, head.root, pin, cut.root, low, pin, latest, proof, consistency,
                        records, tuple(hidden))
                assert verify_at_checkpoint(*args) == tuple(zip(wanted, records))
                if records:
                    rejected(verify_at_checkpoint, *args[:-2], (b'incorrect', *records[1:]), args[-1])
                checks += 1
    assert verify_positions(None, 3, 77, 3, 30, True, None) == ()
    proof = gate.prove(8, 45)
    mutations = (replace(proof, before=None), replace(proof, after=None), replace(proof, hits=proof.hits[1:]),
                 replace(proof, hits=(proof.hits[0],)*len(proof.hits)), replace(proof, ops=bytes([OPEN])+proof.ops),
                 replace(proof, hidden=(bytes(32), *proof.hidden[1:])), replace(proof, after=44))
    for other in mutations:
        rejected(verify_positions, fixture.root, 3, 77, 8, 45, False, other)
    rejected(verify_positions, fixture.root, 3, 77, 8, 45, True, proof)
    rejected(verify_positions, bytes(32), 3, 77, 8, 45, False, proof)
    rejected(verify_positions, None, 3, 77, 3, 30, True, proof)
    rejected(verify_positions, None, 3, 77, 0, 30, True, None)
    rejected(verify_at_checkpoint, fixture.root, 3, 77, head.root, 40, source.at(40).root, 8, 45, False,
             proof, (), (), ())
    rejected(verify_at_checkpoint, fixture.root, 3, 77, head.root, 45, bytes(32), 8, 45, False, proof,
             consistency_path(head, 45), (), ())
    # A 404 below the authenticated head supplies no absence credential.
    wrong = Gateway(lambda c: fixture.fetch(c) if c == 77 else None, 3, 77, fixture.root)
    rejected(wrong.prove, 8, 45)
    return checks


def backward(fetch, start, end, root, high):
    cutoff = end
    while True:
        page = Page.parse(fetch(cutoff), start, cutoff)
        assert fold(page.frontier(page.end)[0]) == root
        for pos in reversed(page.positions):
            if pos < high:
                return pos
        if not page.preceding:
            return None
        cutoff, root = page.positions[0], fold(page.peaks)


def compare(fetch, root, positions, end):
    high = positions[4]+1
    native = Meter(fetch)
    assert backward(native.fetch, 0, end, root, high) == positions[4]
    helper = Meter(fetch)
    proof = check_query(Gateway(helper.fetch, 0, end, root), positions, 0, high, True)
    return dict(postings=len(positions), source_size=end, native=native.totals(), gateway=helper.totals(),
                reader_hidden_hashes=len(proof.hidden), reader_disclosed=len(proof.hits)+2,
                reader_interior_hashes=proof.ops.count(3))


@contextmanager
def upstream_adapter(executable, positions, end, chunk_size):
    with subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        def exchange(data):
            process.stdin.write(json.dumps(data)+'\n')
            process.stdin.flush()
            line = process.stdout.readline()
            if not line:
                raise RuntimeError(f'upstream test adapter stopped with code {process.poll()}')
            return json.loads(line)

        root = bytes.fromhex(exchange(dict(Positions=positions, End=end, ChunkSize=chunk_size)))
        assert root == directory(positions).root()

        def fetch(cutoff):
            body = exchange(cutoff)
            return None if body is None else b64decode(body, validate=True)
        try:
            yield root, fetch
        finally:
            process.stdin.close()
    assert process.returncode == 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--upstream', type=Path, help='built vindex_upstream_fixture.go.in in the pinned upstream module')
    args = parser.parse_args()
    evidence = dict(exhaustive=exhaustive(), original_payload_queries=payloads())
    positions = tuple(i*65536 + ((117*i+7) % 65536) for i in range(8192))
    end = positions[-1]+2
    simulated = NarrowPages(positions, lambda _: 1)
    evidence['single_entry_pages'] = compare(simulated.fetch, simulated.root, positions, end)
    if args.upstream:
        with upstream_adapter(args.upstream.resolve(strict=True), positions, end, 65536) as (root, fetch):
            evidence['upstream_sparse'] = compare(fetch, root, positions, end)
        positions = tuple(range(5, 1505, 3))
        with upstream_adapter(args.upstream.resolve(strict=True), positions, 1600, 65536) as (root, fetch):
            assert len(Page.parse(fetch(1600), 0, 1600).positions) == len(positions)
            gate = Gateway(fetch, 0, 1600, root)
            for high in (0, 1, 7, 72, 999, 1600):
                for latest in (True, False):
                    check_query(gate, positions, high//2, high, latest)
            evidence['dense_single_chunk'] = len(positions)
    print(json.dumps(evidence, sort_keys=True))
