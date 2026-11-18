"""Count actual SHA joins across raw append and publication, and check detached old consistency paths."""

import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from unittest.mock import patch

from check_vindex_history import rejected
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
from rfc_consistency_cache import SuffixCache
from rfc_disk_paths import Files, Reader, Writer


def check(work, data, calendar, limited, weights):
    cache = SuffixCache(1,published_only=limited,weights=weights)
    mirror = SuffixCache(1,published_only=limited,weights=weights)
    oracle = Directory(TreeHash,True)
    for blob in data:
        oracle.append_leaf(TreeHash.leaf(blob))
    used = reads = actual_checkpoints = 0
    join = TreeHash.join
    def counted(left,right):
        nonlocal used
        used += 1
        return join(left,right)
    with Files(work,create=True) as files:
        writer = Writer(files)
        assert writer.checkpoint(cache) == TreeHash.empty
        for n,blob in enumerate(data,1):
            with patch.object(TreeHash,'join',staticmethod(counted)):
                writer.append(blob)
                if n in calendar:
                    root = writer.checkpoint(cache)
                    cost = used
                    assert writer.checkpoint(cache) == root and cost == used
            if n in calendar:
                assert root == oracle.at(n).root
                mirror.publish(n,writer.frontier.peaks)
                actual_checkpoints += 1
        n = len(data)
        bare = n-n.bit_count() + sum(m.bit_count()-1 for m in calendar)
        assert used == bare and cache.stored==mirror.stored and cache.rows==mirror.rows
        if n in calendar:
            bad = list(writer.frontier.peaks)
            bad[0] = bytes(32)
            rejected(cache.publish,n,bad)
    with Files(work) as files:
        direct = Reader(files)
        for n in sorted(calendar):
            cut = cache.cut(n,direct.perfect)
            for m in (0,n//3,n//2,n-1,n):
                path = cut.consistency(m)
                assert path==consistency_path(oracle.at(n),m)
                if not limited or not m or m in calendar:
                    assert cut.fresh<=len(path)
                reads += 1
    return dict(releases=actual_checkpoints, actual_joins=used, bare_joins=bare,
                standalone_extra=mirror.hashes, retained=cache.stored, original_proofs=reads)


if __name__=='__main__':
    n = 1024
    rng = Random(225)
    blobs = [rng.randbytes(i%31) for i in range(n)]
    calendars = [set(range(1,n+1)),{1<<j for j in range(n.bit_length())},
                 set(range(2,n+1,2)),set(range(1,n,2))|{n},
                 {i for i in range(1,n) if rng.randrange(5)==0}|{n}]
    w = {s:{j:2**(s-j) for j in range(1,s-1)} for s in range(1,n.bit_length()+1)}
    results = []
    for i,cal in enumerate(calendars):
        with TemporaryDirectory() as scratch:
            results.append(check(Path(scratch),blobs,cal,i!=0,w if i%2 else None))
    print(json.dumps(results,sort_keys=True))
