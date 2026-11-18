"""Aggregate independently proven raw-to-catalog runs under a pinned Miden program."""

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_digit_runs import require

PROGRAM = Path(__file__).with_name('rfc_catalog_cap.masm')
PROGRAM_HASH = '7c5305a57398c863fc841eb6b5fa8b8f83acd5163c54d472d94344f22e146bd7'
MODULUS = (1 << 64) - (1 << 32) + 1


@dataclass(frozen=True)
class Cap:
    count: int
    digest: tuple
    proof: bytes

    def validate(self):
        require(type(self.count) is int and 0 <= self.count <= 64, 'cap count')
        require(type(self.digest) is tuple and len(self.digest) == 4
                and all(type(x) is int and 0 <= x < MODULUS for x in self.digest), 'cap digest')
        require(type(self.proof) is bytes, 'cap argument')

    def verify(self, vm):
        self.validate()
        vm.verify_execution(PROGRAM_HASH, {'operand_stack': [str(self.count)]},
                            {'stack': list(map(str, self.digest)) + ['0'] * 12}, self.proof)


def manifest_entry(claim):
    claim.validate()
    return dict(size=claim.size, rows=claim.rows, raw=claim.raw_root.hex(),
                catalog=claim.catalog_root.hex())


class CapProver:
    def __init__(self, vm, adapter):
        self.vm = vm
        self.adapter = str(Path(adapter).resolve(strict=True))

    def prove(self, runs):
        with TemporaryDirectory() as work:
            work = Path(work)
            mast, proof, manifest = (work / leaf for leaf in ('cap.mast', 'cap.proof', 'runs.json'))
            self.vm.compile_pinned(PROGRAM, PROGRAM_HASH, mast)
            entries = []
            for i, run in enumerate(runs):
                path = work / f'child-{i}.proof'
                path.write_bytes(run.proof)
                entries.append(dict(manifest_entry(run.catalog.statement), proof=path.name))
            manifest.write_text(json.dumps(entries))
            result = subprocess.run([self.adapter, 'prove', manifest, mast, proof],
                                    capture_output=True, text=True)
            require(result.returncode == 0, result.stderr.strip() or 'cap proof failed')
            digest = tuple(map(int, json.loads(result.stdout)))
            cap = Cap(len(entries), digest, proof.read_bytes())
        cap.verify(self.vm)
        return cap
