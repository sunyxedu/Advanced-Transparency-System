"""Answer chronological key windows at original RFC roots using shared catalog proofs."""

import json
import struct
from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rfc_catalog_archive import layout, local_query
from rfc_catalog_argument import MAX_BYTES, MAX_RECORDS, digest32
from rfc_catalog_cap import Cap
from rfc_catalog_query import Query

PROGRAM = Path(__file__).with_name('rfc_catalog_joint_query.masm')
PROGRAM_HASH = 'afc3076e5c17df831edf6f4586cec7b44f2d05b795be671858a24baeb0da21b7'


def words(digest):
    return struct.unpack('>8I', digest)


def result_root(records, query):
    require(type(records) is tuple and (not query.latest or len(records) <= 1), 'result count')
    state = sha256(b'\x05').digest()
    previous = query.start - 1
    for item in records:
        require(type(item) is tuple and len(item) == 2, 'result encoding')
        pos, raw = item
        require(type(pos) is int and previous < pos < query.stop and type(raw) is bytes
                and len(raw) <= MAX_BYTES, 'result order or payload')
        state = sha256(b'\x06' + state + struct.pack('>I', pos) + TreeHash.leaf(raw)).digest()
        previous = pos
    return state


@dataclass(frozen=True)
class SharedAnswer:
    coverage: int
    high: Cap
    low: Cap
    records: tuple
    proof: bytes


def public_inputs(pin, end, query, high, low):
    require(type(pin) is int and type(end) is int and 0 <= pin <= end <= MAX_RECORDS,
            'unsupported checkpoint')
    require(type(query) is Query and type(high) is Cap and type(low) is Cap, 'query and caps')
    query.validate(pin)
    high.validate()
    low.validate()
    require(high.count + low.count == end.bit_count(), 'binary frontier length')
    fields = (high.count, low.count, pin, end, query.key, query.start, query.stop,
              int(query.latest), *high.digest, *low.digest)
    return {'operand_stack': list(map(str, fields))}


def public_outputs(root, records, query):
    require(digest32(root), 'original RFC root')
    return {'stack': list(map(str, (*words(root), *words(result_root(records, query)))))}


def verify_shared(vm, pin, root, query, answer):
    """Needs only the caller's original pin, request, returned bytes, and the three arguments."""
    require(type(answer) is SharedAnswer, 'shared answer')
    public = public_inputs(pin, answer.coverage, query, answer.high, answer.low)
    expected = public_outputs(root, answer.records, query)
    answer.high.verify(vm)
    answer.low.verify(vm)
    vm.verify_execution(PROGRAM_HASH, public, expected, answer.proof)
    return answer.records


def window_advice(tape, catalog, query):
    """Open two adjacent fences and the intervening certified rows in one canonical tree sweep."""
    rows = catalog.rows
    upper = bisect_left(rows, (query.key, query.stop), key=lambda row: row.order)
    lower = upper if query.latest else bisect_left(rows, (query.key, query.start), hi=upper,
                                                   key=lambda row: row.order)
    tape.extend((lower, upper-lower))
    first = lower - (lower > 0)
    stop = upper + (upper < len(rows))
    cut = catalog.tree.at(len(rows))
    cursor = 0
    while cursor < len(rows):
        if first <= cursor < stop:
            row = rows[cursor]
            tape.extend((row.key, row.position, *words(row.raw_digest)))
            cursor += 1
        else:
            gap = (first if cursor < first else len(rows)) - cursor
            size = 1 << (gap.bit_length()-1)
            if cursor:
                size = min(size, cursor & -cursor)
            tape.extend(words(cut.subroot(cursor, size)))
            cursor += size
    if query.latest:
        if lower and rows[lower-1].order >= (query.key, query.start):
            return (rows[lower-1],)
        return ()
    return rows[lower:upper]


def query_witness(raw, runs, pin, query):
    """Use retained dyadic hashes and indexed boundaries. Only returned payloads are loaded."""
    end = raw.count
    require(type(pin) is int and 0 <= pin <= end <= MAX_RECORDS, 'original checkpoint')
    query.validate(pin)
    spans = layout(end, False)
    require(len(runs) == len(spans), 'missing binary run')
    tape = []
    for (_, width), run in zip(spans, runs):
        d = run.catalog.statement
        require(width == d.size, 'unexpected run size')
        tape.extend((d.size, d.rows, *words(d.raw_root), *words(d.catalog_root)))
    for start, width in spans:
        if start < pin < start + width:
            cut = raw.at(end)
            pos = pin - start - 1
            tape.extend(words(cut.subroot(pin-1, 1)))
            depth = 1
            while depth < width:
                sibling = start + ((pos // depth) ^ 1) * depth
                tape.extend(words(cut.subroot(sibling, depth)))
                depth *= 2
            break
    records = []
    candidate = None
    for (start, width), run in zip(spans, runs):
        catalog = run.catalog
        q = local_query(query, start, width)
        if q is None or not catalog.rows:
            continue
        hits = window_advice(tape, catalog, q)
        if query.latest:
            if hits:
                candidate = (start, catalog, hits[0].position)
        else:
            records.extend((start+row.position, catalog.records[row.position]) for row in hits)
    if candidate is not None:
        start, catalog, pos = candidate
        records.append((start+pos, catalog.records[pos]))
    return tape, tuple(records)


def query_execution(vm, public, tape, expected, *, prove):
    with TemporaryDirectory() as work:
        work = Path(work)
        inputs, output, proof = (work / leaf for leaf in ('data.inputs', 'query.outputs', 'query.proof'))
        inputs.write_text(json.dumps(dict(public, advice_stack=list(map(str, tape)))))
        if prove:
            vm._call('prove', PROGRAM, '-i', inputs, '-o', output, '-p', proof, '--hasher', 'blake3-256')
        else:
            vm._call('run', PROGRAM, '-i', inputs, '-o', output)
        require(json.loads(output.read_text()) == expected, 'guest and independent query roots differ')
        return proof.read_bytes() if prove else None


class SharedFrontier:
    """A publisher holds the most recent receipt for each band. Readers need no cache."""

    def __init__(self, cap_prover, band_bits):
        require(type(band_bits) is int and 0 <= band_bits <= 17, 'band width outside guest profile')
        self.prover = cap_prover
        self.threshold = 1 << band_bits
        self.cached = (None, None)

    def refresh(self, runs):
        split = next((i for i, run in enumerate(runs) if run.catalog.statement.size < self.threshold),
                     len(runs))
        staged = []
        for old, group in zip(self.cached, (runs[:split], runs[split:])):
            claims = tuple(run.catalog.statement for run in group)
            if old is None or old[0] != claims:
                cap = self.prover.prove(group)
            else:
                cap = old[1]
            staged.append((claims, cap))
        self.cached = tuple(staged)
        return tuple(cap for _, cap in self.cached)

    def answer(self, archive, pin, query):
        require(archive.radix_bits == 1, 'joint guest requires binary peaks')
        tape, records = query_witness(archive.raw, archive.peaks, pin, query)
        high, low = self.refresh(archive.peaks)
        end = archive.raw.count
        root = archive.pin(pin)
        public = public_inputs(pin, end, query, high, low)
        expected = public_outputs(root, records, query)
        proof = query_execution(self.prover.vm, public, tape, expected, prove=True)
        answer = SharedAnswer(end, high, low, records, proof)
        verify_shared(self.prover.vm, pin, root, query, answer)
        return answer
