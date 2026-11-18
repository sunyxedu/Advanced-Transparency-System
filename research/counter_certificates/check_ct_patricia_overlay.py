"""Independently enumerate legal old Patricia cuts and compare their exact wire costs."""

from bisect import bisect_left
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import json
from random import Random

from ct_patricia_overlay import ordered_keys, overlay
from ct_semantic_epoch import Archive, Branch, collect_cut, different
from ct_semantic_index import bit


def cuts(node):
    yield None
    if not isinstance(node,Branch):
        yield node
    else:
        for left in cuts(node.left):
            for right in cuts(node.right):
                if left is not None or right is not None:
                    yield (left,right)


def feasible(node,cut,selected,root=True):
    # With an opaque cut, selected means the new key agrees with the whole
    # coarse containing prefix inherited from the nearest parent.
    if cut is None:
        return None if selected or root else (0,0)
    if not isinstance(node,Branch):
        return 0,12+len(node.key)
    side=[[],[]]
    for k in selected:
        if all(bit(k,b)==bit(node.minimum,b) for b in range(node.split)):
            side[bit(k,node.split)].append(k)
    a=feasible(node.left,cut[0],side[0],False)
    b=feasible(node.right,cut[1],side[1],False)
    if a is None or b is None:
        return None
    return a[0]+b[0]+1,a[1]+b[1]


def tested(old,new):
    data=Archive()
    data.prepare([b'raw'],[old])
    z=ordered_keys(new)
    visited,ranks=overlay(data.map,z,Branch,different)
    prior=sorted(old)
    assert ranks==[(bisect_left(prior,k),k in prior) for k in z]
    atoms,splits,_=collect_cut(data.map,z)
    actual=70*len(splits)+sum(12+len(n.key) for n,opened in atoms if opened)
    opt=min(70*x[0]+x[1] for c in cuts(data.map) if (x:=feasible(data.map,c,z)) is not None)
    assert actual==opt and len(visited)>=1


def check(native=None):
    pool=(b'a',b'aa',b'aaz',b'ab',b'b',b'ba.',b'z',b'z~')
    rng=Random(112)
    cases=0
    for _ in range(420):
        old=rng.sample(pool,rng.randrange(1,len(pool)+1))
        batch=rng.sample((*pool,b'!',b'zz',b'aaa',b'aba'),rng.randrange(1,7))
        tested(old,batch)
        cases+=1
    # A longer key on a shorter path can be more expensive to disclose.
    for incoming in ((b'!',),(b'z',),(b'a0',b'a2'),(b'a0',b'!')):
        tested([b'm'+b'~'*900,b'm0',b'm1',b'm02',b'm03'],incoming)
    count=1<<10
    old=[b'm'+format(i,'010b').encode() for i in range(count)]
    new=[b'a'+format(i,'010b').encode() for i in range(count)]
    merged=Archive()
    base=Archive(merged=False)
    for a in (merged,base):a.prepare([b'old'],[old])
    fast,_,after,x=merged.prepare([b'new'],[new])
    raw,_,ref,y=base.prepare([b'new'],[new])
    assert after==ref and x['old_splits']==10 and y['old_splits']==1023 and len(fast)<len(raw)
    if native:
        with TemporaryDirectory() as scratch:
            journal=Path(scratch)/'local'
            journal.write_bytes(fast[112:256])
            actual=subprocess.check_output([native,journal],input=fast)
            assert actual==subprocess.check_output([native,journal],input=raw)
            assert actual[-104:]==after.encode()
    return dict(optima=cases+4,disjoint_keys=count,overlay_splits=x['old_splits'],route_splits=y['old_splits'],
                overlay_witness_bytes=len(fast),route_witness_bytes=len(raw))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument("--native",type=Path)
    print(json.dumps(check(p.parse_args().native),sort_keys=True))
