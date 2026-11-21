"""Verify short work steps, global coordinates, homomorphic joins and header witness refresh."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_static_rsa_vector import read
from static_rsa_vector import RunOpenings


def check(backend):
    n = 16
    zero = bytes(32)
    values = [sha256(bytes([i])).digest() for i in range(n)]
    probes = steps = refreshed = 0
    commitment = {}
    for height in range(n.bit_length()):
        width = 1 << height
        for start in range(0, n, width):
            data = [v if start <= j < start+width else zero for j,v in enumerate(values)]
            direct = backend.prepare(data)
            job = RunOpenings(backend, n, start, width, values.__getitem__)
            while not job.done:
                job.step()
            assert job.used == width*height and len(job.heap) == 2*width-1
            steps += job.used
            commitment[start, width] = backend.unit(direct.commitment)
            if height:
                a, b = commitment[start, width//2], commitment[start+width//2, width//2]
                assert commitment[start, width] == a * b % backend.modulus
            for j in range(start, start+width):
                proof = job.opening(j)
                assert proof == direct.openings[j]
                backend.check(n, j, values[j], direct.commitment, proof)
                probes += 1
    old = [zero]*n
    first = backend.prepare(old)
    for changes in ([0, 5, 8, 15], [0, 3, 12, 15]):
        new = old.copy()
        for i in changes:
            new[i] = values[i] if old[i] == zero else zero
        delta = [(i, int.from_bytes(new[i], "big")-int.from_bytes(old[i], "big")) for i in changes]
        second = backend.prepare(new)
        assert backend.change(n, backend.unit(first.commitment), delta) == backend.unit(second.commitment)
        for i in range(n):
            witness = backend.update_opening(n, i, backend.unit(first.openings[i]), delta)
            assert backend.wire(witness) == second.openings[i]
            refreshed += 1
        first, old = second, new
    return dict(checked_sparse_points=probes, complement_steps=steps, updated_header_witnesses=refreshed,
                public_parameters=backend.identity.hex())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters", type=Path)
    print(json.dumps(check(read(parser.parse_args().parameters)), indent=2))
