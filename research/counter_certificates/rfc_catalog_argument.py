"""Reference TLV projection and detached Miden 0.36.4 certificate interface."""

import json
import re
import struct
import subprocess
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory


PROGRAM = Path(__file__).with_name('rfc_catalog.masm')
PROGRAM_HASH = '64be46a61b3d391fb946a8580f2103a3ba64aed2db8c4d0b705e519dcacc3584'
MAX_RECORDS = 65536
MAX_BYTES = 65535


def projected_keys(raw):
    require(type(raw) is bytes and len(raw) <= MAX_BYTES, 'raw record outside guest profile')
    if not raw or len(raw) < 1 + 4 * raw[0]:
        return ()
    return struct.unpack_from(f'>{raw[0]}I', raw, 1)


def digest32(value):
    return type(value) is bytes and len(value) == 32


@dataclass(frozen=True)
class Row:
    key: int
    position: int
    raw_digest: bytes

    @property
    def order(self):
        return self.key, self.position


class CatalogHash:
    empty = sha256(b'\x04').digest()

    @staticmethod
    def leaf(row):
        require(type(row) is Row and type(row.key) is int and 0 <= row.key < 2**32
                and type(row.position) is int and 0 <= row.position < MAX_RECORDS
                and digest32(row.raw_digest), 'catalog row')
        return sha256(b'\x02' + struct.pack('>II', row.key, row.position) + row.raw_digest).digest()

    @staticmethod
    def join(left, right):
        return sha256(b'\x03' + left + right).digest()


def ordered_handles(incidences):
    """Sort u32 keys stably, preserving chronological occurrence handles at equal keys."""
    handles = list(range(len(incidences)))
    if len(handles) < 256:
        return sorted(handles, key=lambda h: incidences[h].key)
    for shift in range(0, 32, 8):
        buckets = [[] for _ in range(256)]
        for h in handles:
            buckets[(incidences[h].key >> shift) & 255].append(h)
        handles = [h for bucket in buckets for h in bucket]
    return handles


@dataclass(frozen=True)
class Statement:
    size: int
    rows: int
    raw_root: bytes
    catalog_root: bytes

    def validate(self):
        require(type(self.size) is int and 0 <= self.size <= MAX_RECORDS, 'record count')
        require(type(self.rows) is int and 0 <= self.rows <= 255 * self.size, 'catalog count')
        require(digest32(self.raw_root) and digest32(self.catalog_root), 'public digests')
        require(self.size or self.raw_root == TreeHash.empty, 'empty raw root')
        require(self.rows or self.catalog_root == CatalogHash.empty, 'empty catalog root')

    def inputs(self):
        self.validate()
        return {'operand_stack': [str(self.size), str(self.rows)]}

    def outputs(self):
        self.validate()
        limbs = struct.unpack('>16I', self.raw_root + self.catalog_root)
        return {'stack': list(map(str, limbs))}


class Catalog:
    """Prover data. Only the public Statement and argument go to the verifier."""

    def __init__(self, records):
        self.records = tuple(records)
        require(len(self.records) <= MAX_RECORDS, 'too many records for guest')
        raw = Directory(TreeHash, False)
        self.tree = Directory(CatalogHash, True)
        incidences = []
        for i, record in enumerate(self.records):
            keys = projected_keys(record)
            value = TreeHash.leaf(record)
            raw.append_leaf(value)
            incidences.extend(Row(key, i, value) for key in keys)
        self.handles = ordered_handles(incidences)
        self.rows = []
        for handle in self.handles:
            row = incidences[handle]
            if not self.rows or self.rows[-1].order != row.order:
                self.rows.append(row)
                self.tree.append_leaf(CatalogHash.leaf(row))
        self.statement = Statement(len(self.records), len(self.rows), raw.root(), self.tree.root())

    def advice(self):
        values = []
        for raw in self.records:
            values.append(len(raw))
            values.extend(raw)
        values.extend(self.handles)
        return list(map(str, values))


class MidenArgument:
    """Use a locally trusted v0.36.4 CLI, its default kernel, and the pinned MAST."""

    def __init__(self, executable, *, proof_hash='blake3-256'):
        require(proof_hash in ('blake3-256', 'poseidon2'), 'unsupported catalog transcript hash')
        self.executable = str(Path(executable).resolve(strict=True))
        self.proof_hash = proof_hash

    def _call(self, *args):
        result = subprocess.run([self.executable, *args], capture_output=True, text=True)
        if result.returncode:
            raise ValueError(result.stderr.strip() or 'Miden command failed')
        return result.stdout

    def check_program(self):
        with TemporaryDirectory() as work:
            self.compile_pinned(PROGRAM, PROGRAM_HASH, Path(work) / 'guest.mast')

    def compile_pinned(self, source, program_hash, destination):
        report = self._call('compile', '-a', source, '-o', destination)
        require(f'program hash is {program_hash}' in report.splitlines(), 'unexpected MAST')

    def prove(self, catalog):
        claim = catalog.statement
        with TemporaryDirectory() as work:
            work = Path(work)
            private = work / 'private.inputs'
            output = work / 'prover.outputs'
            proof = work / 'argument.proof'
            private.write_text(json.dumps({**claim.inputs(), 'advice_stack': catalog.advice()}))
            self._call('prove', PROGRAM, '-i', private, '-o', output, '-p', proof,
                       '--hasher', self.proof_hash)
            require(json.loads(output.read_text()) == claim.outputs(), 'guest and host roots differ')
            certificate = proof.read_bytes()
        self.verify(claim, certificate)
        return certificate

    def verify(self, claim, certificate):
        """Verify with public inputs and independently encoded roots, without raw bytes."""
        require(type(claim) is Statement and type(certificate) is bytes, 'certificate input')
        self.verify_execution(PROGRAM_HASH, claim.inputs(), claim.outputs(), certificate)

    def verify_execution(self, program_hash, inputs, outputs, certificate):
        require(type(certificate) is bytes, 'encoded execution proof')
        with TemporaryDirectory() as work:
            work = Path(work)
            public = work / 'public.inputs'
            expected = work / 'expected.outputs'
            proof = work / 'argument.proof'
            public.write_text(json.dumps(inputs))
            expected.write_text(json.dumps(outputs))
            proof.write_bytes(certificate)
            report = self._call('verify', '-i', public, '-o', expected, '-p', proof,
                                '-x', program_hash)
        security = re.search(r'^Verification complete in [0-9]+ ms\. Security level: (\d+) bits$',
                             report, re.MULTILINE)
        require(security and int(security.group(1)) >= 96, 'guest proof security estimate')
