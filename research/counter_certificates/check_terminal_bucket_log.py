"""Exercise terminal overflow, exact-key collisions in short filters, live splits and old cutoffs."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
from itertools import combinations
from random import Random

from check_vindex_history import rejected
import checkpoint_shared_cut as cut
import deferred_terminal as bucket
import nested_postings as hist
import terminal_bucket_log as log


def run(seed, capacity, batch=False):
    rng = Random(seed)
    models = [log.Archive(log.Profile(128,2,4,10,direct=direct,terminal_capacity=capacity,batch=batch)) for direct in (False,True)]
    keys = [0,256,512,768,*(rng.getrandbits(128) for _ in range(52))]
    by_key, pos, stats = {},0,Counter()
    for n in range(180):
        rows = []
        for _ in range(rng.choice((0,1,2,4,7,11,18))):
            k = rng.choice(keys[:4] if pos % 3 else keys)
            g = hist.Group()
            for _ in range(1+int(pos%11 == 0)):
                h = sha256(pos.to_bytes(8,"big")).digest()
                g.append(hist.Node.single(pos,h))
                by_key.setdefault(k,[]).append((pos,h))
                pos += 1
            rows.append((k,g.root()))
        refs = [(k,node.ref) for k,node in rows]
        for model in models:
            before = model.root
            proof = model.add(rows)
            assert log.verify(model.p,before,refs,proof) == model.root
            stats["compactions"] += len(proof.compactions)
            if proof.compactions and n % 7 == 0:
                rejected(log.verify,model.p,before,refs,replace(proof,compactions=()))
                for i, step in enumerate(proof.compactions):
                    if step.fragments:
                        corrupt = (*proof.compactions[:i],replace(step,fragments=()),*proof.compactions[i+1:])
                        rejected(log.verify,model.p,before,refs,replace(proof,compactions=corrupt))
                        break
            for key in (0,256,1024,rng.choice(keys),488123):
                low, high = sorted((rng.randrange(pos+1),rng.randrange(pos+1)))
                for lo, hi in ((low,high),(0,pos),(low,low)):
                    expected = tuple(v for v in by_key.get(key,()) if lo <= v[0] < hi)
                    for latest in (False,True):
                        e = model.open(key,lo,hi,latest)
                        assert log.read(model.p,model.root,key,lo,hi,latest,e) == (expected[-1:] if latest else expected)
                        stats["queries"] += 1
                        if e.path and type(e.path[-1]) is log.BucketVisit:
                            v = e.path[-1]
                            if v.proof.fragments is not None:
                                stats["pending_openings"] += 1
                                if stats["pending_openings"] % 97 == 0:
                                    bad = replace(v,proof=replace(v.proof,fragments=None))
                                    rejected(log.read,model.p,model.root,key,lo,hi,latest,
                                             replace(e,path=(*e.path[:-1],bad)))
                            if v.proof.base is not None:
                                stats["static_openings"] += 1
                                if stats["static_openings"] % 131 == 0:
                                    bad = replace(v,proof=replace(v.proof,base=None))
                                    rejected(log.read,model.p,model.root,key,lo,hi,latest,
                                             replace(e,path=(*e.path[:-1],bad)))
    for model in models:
        items = [model.top]
        branches = leaves = 0
        while items:
            node = items.pop()
            if type(node) is cut.Page:
                branches += 1
                items.extend(node.table.edges.values())
            else:
                leaves += 1
                assert node.state.base.size <= capacity and node.state.tail.size < capacity
        assert branches and leaves >= 2
        stats["direct_leaves" if model.p.direct else "buffered_leaves"] = leaves
    assert stats["static_openings"] and stats["pending_openings"]
    return dict(raw_occurrences=pos,**stats)


def ranges():
    cases = 0
    for direct in (False,True):
        p = log.Profile(64,2,4,10,direct=direct,batch=True)
        for size in range(1,11):
            for keys in combinations((0,1,2,3,4,8,14,66,255,1 << 60),size):
                rows = [(k,None) for k in keys]
                stack = [log.partition(p,rows)]
                while stack:
                    s = stack.pop()
                    if s.level is None:
                        assert s.stop == s.first+1
                        continue
                    low,high = keys[s.first],keys[s.stop-1]
                    assert s.level == p.depth-1-((low ^ high).bit_length()-1)//p.bits
                    assert s.children[0].first == s.first and s.children[-1].stop == s.stop
                    slots = []
                    for sub in s.children:
                        j = p.slot(keys[sub.first],s.level)
                        assert all(p.slot(k,s.level)==j for k in keys[sub.first:sub.stop])
                        slots.append(j)
                    assert slots == sorted(set(slots)) and all(a.stop == b.first for a,b in zip(s.children,s.children[1:]))
                    stack.extend(s.children)
                cases += 1
    return cases


if __name__ == "__main__":
    print("ordered sparse split fixtures",ranges())
    for q in (4,16):
        for batch in (False,True):
            print(q,batch,run(4638,q,batch))
