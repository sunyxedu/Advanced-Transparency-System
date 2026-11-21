"""Check the split-width induction on actual recursive verification calls and exhaustive small degrees."""

from itertools import product
import json
from random import Random
import sys

import balanced_history as bh
from directory_workspace import Physical, merged_roots
import nested_postings as history
import repeat_directory_wire as codec
from hashlib import sha256


def checked():
    cases = 0
    for b in range(2,8):
        for degree in range(1,b+1):
            for counts in product(range(1,5),repeat=degree):
                assert merged_roots(counts,b) <= max(counts)
                cases += 1
    p = codec.profile()
    tree = bh.Archive(p,Random(17))
    current = []
    examined = returned = peak_kids = max_active = nested = 0
    def event(frame, kind, result):
        nonlocal examined, returned, peak_kids, max_active, nested
        if (frame.f_code.co_name != "apply" or frame.f_globals is not bh.__dict__
                or kind not in ("call","return")):
            return
        scope = frame.f_locals
        plan = scope["p"]
        record = scope["w"]
        rank = record.rank if type(record) is bh.PageStep else 0
        if kind == "call":
            if current and current[-1][0] is frame.f_back:
                expected = current[-1][1]
            else:
                nested += bool(current)
                expected = Physical(plan.arity,plan.generation_size(plan.arity),plan.bucket.capacity,rank,len(scope["incoming"]))
            assert len(scope["incoming"]) <= expected.at_level(rank)
            current.append((frame,expected))
            max_active = max(max_active,len(current))
            examined += 1
        else:
            saved, expected = current.pop()
            assert saved is frame and 1 <= len(result) <= expected.replacements
            if "kids" in scope:
                assert len(scope["kids"]) <= expected.child_edges
                assert len(result) == (len(scope["kids"])+plan.arity-1)//plan.arity
                peak_kids = max(peak_kids,len(scope["kids"]))
            returned = max(returned,len(result))

    tick = 0
    def batch(keys):
        nonlocal tick
        leaf = history.Node.single(tick,sha256(tick.to_bytes(8,"big")).digest())
        tick += 1
        rows = [(k,leaf) for k in sorted(set(keys))]
        old = tree.root
        evidence = tree.add(rows)
        prior = sys.getprofile()
        try:
            sys.setprofile(event)
            assert bh.verify(p,old,[(k,v.ref) for k,v in rows],evidence) == tree.root
        finally:
            sys.setprofile(prior)
        assert not current

    # A large new frontier followed by distinct, alternating and deliberately repeated routes.
    batch(range(0,12288,3))
    for i in range(640):
        batch([3*int(f"{i%512:09b}"[::-1],2), (13*i)%1409, (i%5)*128])
    for i in range(16):
        batch(range(i,12500,97))
    assert examined > 1000 and returned > 16 and peak_kids > p.arity and nested > 0
    return dict(small_child_lists=cases,original_transitions=tick,physical_calls=examined,nested_calls=nested,
                largest_replacement_vector=returned,largest_explicit_child_table=peak_kids,peak_active_calls=max_active)


if __name__ == "__main__":
    print(json.dumps(checked(),sort_keys=True))
