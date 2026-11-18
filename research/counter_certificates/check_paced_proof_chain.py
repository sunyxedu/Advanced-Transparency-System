"""Independently check releases, child availability, quotas and live covers at every tick."""

import json
from collections import Counter
from itertools import chain

from paced_proof_chain import Calendar, Stage


def check(n, block):
    cal = Calendar(block)
    completed, remaining = set(), {}
    starts, parents = Counter(), Counter()
    max_pieces, max_levels = 0, 0
    for tick in range(1, n+1):
        active = list(cal.active(tick))
        assert len(active) == len(set(active)) and all(v.release <= tick <= v.due for v in active)
        for v in active:
            if tick == v.release:
                children = list(cal.children(v))
                assert all(c in completed for c in children)
                if children:
                    assert children[0].start == v.start and children[-1].stop == v.stop
                    assert all(a.stop == b.start for a,b in zip(children, children[1:]))
                    assert all(c.stage+1 == v.stage for c in children)
                if v.stage is Stage.PREFIX:
                    assert len(children) <= 2*(v.stop//block).bit_length()
                # An indivisible, nonuniform work model exercises window rounding and residuals.
                work = 41 + sum(9+(c.stop-c.start).bit_length()**2 for c in children)
                remaining[v] = [work, v.quota(work)]
                starts[v.stage] += 1
                parents[v.stage] += len(children)
            residual, quota = remaining[v]
            remaining[v][0] = max(0, residual-quota)
            if tick == v.due:
                assert remaining[v][0] == 0
                del remaining[v]
                completed.add(v)
        assert all(v in active for v in remaining)
        pieces = list(cal.open(tick))
        assert pieces[0].start == 0 and pieces[-1].stop == tick
        assert all(a.stop == b.start for a,b in zip(pieces, pieces[1:]))
        assert all(p in completed for p in pieces)
        assert len(pieces) <= 1+8*block.bit_length()
        max_pieces = max(max_pieces, len(pieces))
        max_levels = max(max_levels, len(active))
    # A second enumeration starts with all source intervals, independently of active().
    spans = set(cal.job(Stage.STEP, t, 1) for t in range(1,n+1))
    for stage, first, cap in ((Stage.LOCAL, 1, block), (Stage.BLOCKS, block, n)):
        width = first
        while width <= cap and width <= n:
            spans.update(cal.job(stage, e, width) for e in range(width, n+1, width))
            width *= 2
    highs = (cal.job(Stage.PREFIX, e, e) for e in range(block,n+1,block))
    assert completed == {v for v in chain(spans, highs) if v.due <= n}
    assert starts[Stage.STEP] == n and not list(cal.open(0))
    return max_pieces, max_levels


if __name__ == '__main__':
    profiles = [(n,b) for n in (1,2,3,7,17,64,257,1025,2048) for b in (1,2,4,8,32,128,512)]
    results = [check(n,b) for n,b in profiles]
    print(json.dumps(dict(profiles=len(profiles),original_cuts=sum(n for n,b in profiles),
                          max_receipts=max(p for p,h in results),max_active_jobs=max(h for p,h in results))))
