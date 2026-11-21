"""Prove native historical page statements and check them from a pinned guest image."""

from hashlib import sha256
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import hash_epoch_program as jobs
from packed_digit_runs import require
from vindex_history import digest


class Reader:
    def __init__(self, host, image):
        require(digest(image), 'invalid hash page verifier image')
        self.host, self.image = host, image

    def verify_file(self, expected, path):
        require(verified_journal(self.host, self.image.hex(), path) == expected,
                'different native hash page statement')

    def verify(self, expected, receipt):
        require(type(receipt) is bytes, 'missing native hash page receipt')
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'receipt'
            path.write_bytes(receipt)
            self.verify_file(expected, path)


class Publisher(Reader):
    def __init__(self, host, image, program, folder):
        super().__init__(host, image)
        self.program, self.folder = program, Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def stored(self, expected):
        return self.folder / (sha256(self.image + expected).hexdigest() + '.receipt')

    def issue(self, wire, expected, children):
        destination = self.stored(expected)
        if destination.exists():
            self.verify_file(expected, destination)
            return destination
        with TemporaryDirectory(dir=self.folder) as working:
            private, result = Path(working) / 'input', Path(working) / 'receipt'
            private.write_bytes(wire)
            subprocess.run([self.host, 'prove', self.program, private, result, 'succinct', *children],
                           env=dict(os.environ, RISC0_DEV_MODE='0'), check=True)
            self.verify_file(expected, result)
            os.replace(result, destination)
        return destination

    def prove(self, wire, expected, children=()):
        with TemporaryDirectory(dir=self.folder) as working:
            paths = []
            for number, proof in enumerate(children):
                path = Path(working) / str(number)
                path.write_bytes(proof)
                paths.append(path)
            return self.issue(wire, expected, paths).read_bytes()

    def compile(self, expected, transcript):
        """Issue only the jobs used by a selected opening in a full-disclosure reference run."""
        def visit(want, replay, in_cap):
            parts = caps.decode(replay)
            require(type(parts) is list and len(parts) == 2 and type(parts[0]) is bytes and
                    len(parts[0]) >= 9 and type(parts[1]) is list, 'malformed reference job')
            if in_cap:
                require(parts[0][8] in (jobs.BASE, jobs.MICRO, jobs.MERGE), 'nested native page cap')
            children = iter(parts[1])
            paths = []

            def accept(image, child):
                item = next(children, None)
                require(image == self.image and item is not None, 'missing or unapproved native page assumption')
                paths.append(visit(child, item, True))

            require(jobs.execute(parts[0], accept) == want and next(children, None) is None,
                    'reference job does not open the requested claim')
            return self.issue(parts[0], want, paths)

        return visit(expected, transcript, False).read_bytes()
