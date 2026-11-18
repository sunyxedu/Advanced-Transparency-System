"""Detached interval claims and proof generation for the typed raw-to-posting map transition."""

import json
import struct
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_digit_runs import require
from rfc_belt_index import State, verify_step
from rfc_catalog_argument import MAX_RECORDS, digest32, projected_keys

SOURCE = Path(__file__).with_name('rfc_belt_source.masm')
SOURCE_HASH = '6fc54a5a331596255c689f0288376607bbd11203099496fc8563985a5d948fb6'


def limbs(digest):
    require(digest32(digest), 'SHA-256 digest')
    return struct.unpack('>8I', digest)


@dataclass(frozen=True)
class Interval:
    start: int
    end: int
    before: bytes
    after: bytes

    def validate(self):
        require(type(self.start) is int and type(self.end) is int and 0 <= self.start < self.end <= MAX_RECORDS
                and digest32(self.before) and digest32(self.after), 'public source interval')

    def inputs(self):
        self.validate()
        return {'operand_stack': list(map(str, (self.start, self.end, *limbs(self.before))))}

    def outputs(self):
        self.validate()
        return {'stack': list(map(str, limbs(self.after))) + ['0']*8}

    def verify(self, vm, proof):
        vm.verify_execution(SOURCE_HASH, self.inputs(), self.outputs(), proof)


def encode_increment(update):
    yield len(update.prior)
    for piece in update.prior:
        yield 2*piece.count + int(not piece.perfect)
        yield from limbs(piece.digest)
    yield from update.old_program
    yield from update.new_program


def encode_record(raw, step):
    keys = projected_keys(raw)
    yield len(raw)
    yield from raw
    yield from sorted(range(len(keys)), key=keys.__getitem__)
    yield from encode_increment(step.raw)
    for path, update in step.updates:
        yield int(path.entry is not None)
        if path.entry is not None:
            yield path.entry.key
            yield path.entry.count
            yield from limbs(path.entry.root)
        yield len(path.path)
        for depth, sibling in path.path:
            yield depth
            yield from limbs(sibling)
        yield from encode_increment(update)


class Batch:
    def __init__(self, before, steps):
        require(type(before) is State, 'initial interval state')
        self.tape = [*limbs(before.raw), *limbs(before.mapping)]
        state = before
        for raw, step in steps:
            state = verify_step(state, raw, step)
            self.tape.extend(encode_record(raw, step))
        self.claim = Interval(before.end, state.end, before.digest(), state.digest())
        self.claim.validate()

    def private(self):
        return {**self.claim.inputs(), 'advice_stack': list(map(str, self.tape))}

    def prove(self, vm):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            private, output, proof = (work / name for name in ('source.inputs', 'source.outputs', 'source.proof'))
            private.write_text(json.dumps(self.private()))
            vm._call('prove', SOURCE, '-i', private, '-o', output, '-p', proof, '--hasher', vm.proof_hash)
            require(json.loads(output.read_text()) == self.claim.outputs(), 'native and guest final state')
            certificate = proof.read_bytes()
        self.claim.verify(vm, certificate)
        return certificate
