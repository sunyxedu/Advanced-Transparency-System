"""Fixed-depth interval proof composition and cold verification at an independently pinned CT root."""

from dataclasses import dataclass
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from packed_digit_runs import require
from rfc_belt_argument import Interval, SOURCE_HASH
from rfc_belt_index import GENESIS, State, verify_query

TEMPLATE = Path(__file__).with_name('rfc_belt_chain.masm.in')
PROGRAMS = (SOURCE_HASH, 'cd1ebdd3a79846eeaed30f697058665b9536994c1daea6d0eb07aecd45d84b15',
            '7730370fc660daa7982471a91c6512ac15860bf8a2a16530b19a8f90bbad3737')


def descriptor(claim):
    claim.validate()
    return dict(start=claim.start, end=claim.end, before=claim.before.hex(), after=claim.after.hex())


@dataclass(frozen=True)
class Receipt:
    level: int
    claim: Interval
    proof: bytes

    def verify(self, vm):
        require(type(self.level) is int and 0 <= self.level < len(PROGRAMS) and
                type(self.claim) is Interval and type(self.proof) is bytes, 'typed interval proof')
        vm.verify_execution(PROGRAMS[self.level], self.claim.inputs(), self.claim.outputs(), self.proof)


def verify_history(vm, receipts, state, pin, original, query, evidence):
    """The caller authenticates the original (size, RFC root) using the log's checkpoint policy."""
    require(type(state) is State and type(receipts) is tuple and len(receipts) <= state.end, 'state certificate list')
    at, digest = 0, GENESIS.digest()
    for receipt in receipts:
        require(type(receipt) is Receipt and type(receipt.claim) is Interval and receipt.claim.start == at
                and receipt.claim.end <= state.end and receipt.claim.before == digest, 'source chain boundary')
        receipt.verify(vm)
        at, digest = receipt.claim.end, receipt.claim.after
    require(at == state.end and digest == state.digest(), 'certified final state opening')
    return verify_query(state, pin, original, query, evidence)


class ChainProver:
    def __init__(self, vm, adapter):
        self.vm = vm
        self.adapter = Path(adapter).resolve(strict=True)

    def compile(self, level, work):
        require(type(level) is int and 1 <= level < len(PROGRAMS), 'recursive program level')
        text = TEMPLATE.read_text()
        for i, word in enumerate(struct.unpack('<4Q', bytes.fromhex(PROGRAMS[level-1]))):
            text = text.replace(f'@CHILD_{i}@', str(word))
        source = work/f'chain-{level}.masm'
        mast = work/f'chain-{level}.mast'
        source.write_text(text)
        self.vm.compile_pinned(source, PROGRAMS[level], mast)
        return mast

    def prove(self, level, children, *, proof_hash='poseidon2'):
        require(type(level) is int and 1 <= level < len(PROGRAMS) and type(children) is tuple and children
                and proof_hash in ('poseidon2', 'blake3-256'), 'recursive child profile')
        require(all(type(r) is Receipt and r.level == level-1 and type(r.proof) is bytes for r in children),
                'unexpected child level')
        first, last = children[0].claim, children[-1].claim
        claim = Interval(first.start, last.end, first.before, last.after)
        for left, right in zip(children, children[1:]):
            require(left.claim.end == right.claim.start and left.claim.after == right.claim.before, 'child boundary')
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            mast = self.compile(level, work)
            entries = []
            for i, child in enumerate(children):
                path = work/f'child-{i}.proof'
                path.write_bytes(child.proof)
                entries.append(dict(claim=descriptor(child.claim), proof=path.name))
            manifest, path = work/'children.json', work/'chain.proof'
            manifest.write_text(json.dumps(dict(child_program=PROGRAMS[level-1], claim=descriptor(claim), children=entries)))
            result = subprocess.run([self.adapter, 'chain-prove', manifest, mast, path, proof_hash],
                                    capture_output=True, text=True)
            require(result.returncode == 0, result.stderr.strip() or 'interval composition failed')
            receipt = Receipt(level, claim, path.read_bytes())
        receipt.verify(self.vm)
        return receipt
