"""Check the page-store state at old cuts with immutable-path sharing and a detached transition verifier."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_static_rsa_vector import read
import packed_page_store as pages


def check(backend):
    p = pages.Profile(backend, sha256(b"packed slot history").digest(), 32, 2, 2)
    archive = pages.Archive(p)
    writes = (0, 0, 7, 3, 15, 1, 7, 15, 4, 3, 2, 12, 0, 0, 12, 15)
    cuts = [archive.pin]
    for s in writes:
        proof = archive.append(s)
        detached = p.advance(cuts[-1], s, proof)
        assert detached == archive.pin
        cuts.append(detached)
    count = shared = 0
    for i, pin in enumerate(cuts):
        targets = sorted({0, i % p.limit, 12, 15})
        _, proof = archive.paths(pin, targets)
        opened = p.read_paths(pin, targets, proof)
        assert {s: pair[0] for s, pair in opened.items()} == {s: writes[:i].count(s) for s in targets}
        shared += sum(len(archive.paths(pin, [s])[1]) for s in targets) - len(proof)
        count += len(targets)
    bad = archive.paths(cuts[-1], [0])[1]
    bad[0][0] = p.zero
    try:
        p.read_paths(cuts[-1], [0], bad)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted an altered retained page")
    return dict(assignments=len(writes), immutable_pages=p.inner(archive.pin).count, page_bytes=p.page_bytes,
                old_values_checked=count, shared_page_openings=shared, setup=backend.identity.hex())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters", type=Path)
    print(json.dumps(check(read(parser.parse_args().parameters)), indent=2))
