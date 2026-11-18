"""Compare the on-disk range archive with standard VIndex pages and independent RFC subtrees."""

import argparse
import json
import os
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from check_vindex_history import check_query, directory, rejected, upstream_adapter
from vindex_history import Gateway, U64
from vindex_prefix_store import ChunkPages, PeakFile, PostingFrontiers, Prefix, WORD, rank_group


class CountedFile(PeakFile):
    def __init__(self, file):
        super().__init__(file)
        self.spans = []
        self.written = 0

    def read_span(self, offset, words):
        self.spans.append((offset, words))
        return super().read_span(offset, words)

    def write(self, offset, nodes):
        self.written += len(nodes)
        super().write(offset, nodes)


def group_checks():
    ranks = set(range(1 << 17))
    rng = Random(71)
    for h in range(1, 65):
        pivot = 1 << h
        ranks.update(i for i in range(max(0, pivot-70), min(pivot+70, U64)))
        ranks.update(rng.getrandbits(h) for _ in range(128))
    for p in ranks:
        a, g = rank_group(p)
        assert g & (g-1) == 0 and a % g == 0 and a <= p < a+g
        assert g-1 <= a.bit_count() < 2*g
        parent = p // (2*g) * (2*g)
        assert 2*g > 1+parent.bit_count()
        assert p.bit_count() == a.bit_count() + (p-a).bit_count()
        assert rank_group(a) == (a, g)
        if a+g < U64:
            assert rank_group(a+g)[0] == a+g
        assert a.bit_count()+p-a <= 2*p.bit_count()
    return len(ranks)


def reference(tree, count):
    values = []
    while count:
        width = count & -count
        values.append(tree.layers[width.bit_length()-1][count//width-1])
        count -= width
    return tuple(reversed(values))


def archive(work):
    # Per-key append and demand times vary independently and may interleave on the same file.
    capacity = 16384
    patterns = (lambda p: True, lambda p: p % 137 == 0, lambda p: not p,
                lambda p: p.bit_count() < 4, lambda p: p.bit_count() > 7)
    positions = tuple(7*i+i%3 for i in range(capacity))
    tree = directory(positions)
    refs = [[] for _ in patterns]
    path = work/'peaks'
    with path.open('xb+') as disk:
        arena = CountedFile(disk)
        keys = [PostingFrontiers(arena) for _ in patterns]
        for p in range(capacity+1):
            for key, keep, entries in zip(keys, patterns, refs):
                if keep(p):
                    ref = key.retain()
                    writes = arena.written
                    assert key.retain() == ref and arena.written == writes
                    entries.append(ref)
                if p < capacity:
                    key.append(positions[p])
        assert all(key.root() == tree.root() for key in keys)
        duplicate = keys[0].last
        rejected(keys[0].append, duplicate)
        assert keys[0].root() == tree.root()
        disk.flush()
        os.fsync(disk.fileno())
        reserved = path.stat().st_size//WORD
        all_used = arena.written
    del keys, arena
    # Read historical descriptors with no writer peaks, raw leaves or earlier client state.
    with path.open('rb') as disk:
        reader = CountedFile(disk)
        scheduled = [(ref, j) for j, entries in enumerate(refs) for ref in entries]
        Random(119).shuffle(scheduled)
        for ref, _ in scheduled:
            reader.spans.clear()
            assert reader.frontier(ref) == reference(tree, ref.rank)
            if not ref.rank:
                assert not reader.spans
                continue
            assert len(reader.spans) == 1
            start, length = reader.spans[0]
            assert start == ref.offset and ref.rank.bit_count() <= length <= 2*ref.rank.bit_count()
            for block in (1, 4, 32, 128):
                blocks = (start+length-1)//block - start//block + 1
                assert blocks <= (2*ref.rank.bit_count()+block-1)//block + 1
        rejected(reader.frontier, Prefix(capacity-1, reserved))
    direct = sum(ref.rank.bit_count() for entries in refs for ref in entries)
    assert all_used <= reserved <= 2*direct
    used_by_key = []
    for entries in refs:
        groups = {rank_group(ref.rank) for ref in entries if ref.rank}
        slots = sum(a.bit_count()+g-1 for a,g in groups)
        baseline = sum(ref.rank.bit_count() for ref in entries)
        assert slots <= min(2*baseline, 3*(capacity+1+capacity.bit_length()))
        used_by_key.append(dict(requested=len(entries), direct=baseline, reserved=slots))
    assert sum(key['reserved'] for key in used_by_key) == reserved
    return dict(reads=len(scheduled), reserved=reserved, written=all_used, direct=direct, schedules=used_by_key)


def actual_pages(work, binary):
    sparse = tuple(i*65536 + (117*i+7) % 65536 for i in range(8192))
    dense = tuple(range(9, 3209, 2))
    rng = Random(488)
    mixed = tuple(sorted(rng.sample(range(1 << 18), 7701)))
    cases = []
    for j, (positions, chunk) in enumerate(((sparse,65536), (dense,65536), (mixed,64))):
        end = positions[-1]+4
        with (work/f'pages-{j}').open('xb+') as disk:
            arena = CountedFile(disk)
            pages = ChunkPages(arena, chunk)
            for pos in positions:
                pages.append(pos)
            direct = sum(c.prefix.rank.bit_count() for c in pages.chunks)
            slots = os.fstat(disk.fileno()).st_size//WORD
            assert slots <= min(2*direct, 3*(len(positions)+1+len(positions).bit_length()))
            root = pages.postings.root()
            with upstream_adapter(binary, positions, end, chunk) as (verified, upstream):
                assert root == verified
                cutoffs = {0, 1, end, end-1, positions[0], positions[0]+1, positions[-1]}
                for _ in range(50):
                    cutoffs.add(rng.randrange(end))
                    x = rng.choice(positions)
                    cutoffs.update((x, x+1))
                for cut in cutoffs:
                    assert pages.page(cut, end) == upstream(cut)
                # The gateway consumes only this service's public bytes at arbitrary cutoffs.
                gate = Gateway(lambda c: pages.page(c,end), 0, end, root)
                for high in (0, positions[0], positions[4]+1, end//2, end):
                    lower = max(0, high-20*max(1, end//len(positions)))
                    for latest in (True, False):
                        check_query(gate, positions, lower, high, latest)
            cases.append(dict(postings=len(positions), chunks=len(pages.chunks), direct=direct,
                              reserved=slots, written=arena.written, upstream_pages=len(cutoffs)))
    return cases


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--upstream', type=Path, help='pinned Go page fixture executable')
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        report = dict(group_equations=group_checks(), file=archive(work))
        if args.upstream:
            report['official_pages'] = actual_pages(work, args.upstream.resolve(strict=True))
        print(json.dumps(report, sort_keys=True))
