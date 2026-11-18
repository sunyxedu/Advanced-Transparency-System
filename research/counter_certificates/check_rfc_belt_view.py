"""Compare retained and reconstructed RFC views, including the work of batched lookups."""

from hashlib import sha256
import json
from random import Random

from check_rfc_typed_belt import reject
from rank_page_cover import Directory, split_size
from rfc_belt_view import BeltDirectory
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_typed_belt import Stream, TypedBelt


def canonical_ranges(n):
    pending = [(0, n)] if n else []
    while pending:
        start, size = pending.pop()
        yield start, size
        if size > 1:
            half = split_size(size)
            pending.extend(((start, half), (start+half, size-half)))


def check():
    rng = Random(11729)
    nodes = paths = windows = old = 0
    for domain in (Stream.RAW, Stream.POSTING):
        belt = TypedBelt(domain)
        views = BeltDirectory(belt)
        reference = Directory(domain.tree, True)
        saved = []
        assert views.at(0).root == domain.tree.empty
        for n in range(1, 2050):
            digest = sha256(n.to_bytes(8, 'big')).digest()
            previous = len(belt.nodes)
            belt.append_leaf(digest)
            assert len(belt.nodes)-previous <= 6
            reference.append_leaf(digest)
            for size in {n, rng.randrange(n+1)}:
                cut = views.at(size)
                target = reference.at(size)
                assert cut.root == target.root
                if size <= 32 or n in (37, 255, 513, 1024, 2049):
                    for start, length in canonical_ranges(size):
                        assert cut.subroot(start, length) == target.subroot(start, length)
                        nodes += 1
                first = rng.randrange(size+1)
                cut = views.at(size)
                path = consistency_path(cut, first)
                assert path == consistency_path(target, first)
                if domain is Stream.RAW:
                    verify_consistency(first, size, reference.at(first).root, cut.root, path)
                assert len(cut._nodes) <= 2*size.bit_length()+1
                paths += 1
                # Only the two rank boundaries are exposed to subroot lookups.
                if size:
                    lo = rng.randrange(size)
                    hi = rng.randrange(lo+1, size+1)
                    cut = views.at(size)
                    pending = [(0, size)]
                    while pending:
                        start, length = pending.pop()
                        if start >= hi or start+length <= lo:
                            assert cut.subroot(start, length) == target.subroot(start, length)
                        elif length > 1 and (start < lo or hi < start+length):
                            half = split_size(length)
                            pending.extend(((start, half), (start+half, length-half)))
                    assert len(cut._nodes) <= 4*size.bit_length()+1
                    windows += 1
            if n < 18 or n % 223 == 0:
                saved.append(views.at(n))
        for cut in saved:
            target = reference.at(cut.n)
            for start, length in canonical_ranges(cut.n):
                assert cut.subroot(start, length) == target.subroot(start, length)
                old += 1
        reject(views.at, -1)
        reject(views.at, 2050)
        reject(views.at(7).subroot, 2, 5)
        reject(views.at(8).subroot, 1, 2)
    return dict(canonical_nodes=nodes, consistency_paths=paths, rank_windows=windows,
                retained_view_nodes=old)


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
