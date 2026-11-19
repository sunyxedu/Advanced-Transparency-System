"""Check whole-fragment commitments on the same trace as the indexed sorted-run and sparse controls."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import compact_packet_directory as comp
import packet_directory as pd
import packet_fragments as fc
from check_vindex_history import rejected
from packet_filters import reference
from packet_runs import Geometry,Row


def check(filters):
    p=pd.Profile(32,3,Geometry.make((8,)),True,True,True,True,filters,True,True)
    archive,other=comp.Archive(p),comp.Archive(replace(p,chain=False))
    rng=Random(311)
    rows=[]
    checks=releases=0
    for _ in range(135):
        part=[]
        for _ in range(rng.randrange(1,9)):
            key=rng.choice((0,1,1<<14,rng.randrange(32),rng.getrandbits(32)))
            v=Row(key,len(rows),sha256(len(rows).to_bytes(4,"big")).digest())
            rows.append(v)
            part.append(v)
        before=archive.state
        order,call=archive.add_block(part)
        assert comp.update_block(p,before,part,order,call)==archive.state
        other.add_block(part)
        if hasattr(call.body,"merge") and type(call.body.merge) is fc.Merge and call.body.merge.groups:
            proof=call.body.merge
            replacement=replace(proof,groups=proof.groups[:-1])
            rejected(comp.update_block,p,before,part,order,replace(call,body=replace(call.body,merge=replacement)))
            releases+=1
        assert set(archive.pages)==set(other.pages) and set(archive.postings)==set(other.postings)
        for at,node in archive.pages.items():
            ref=other.pages[at]
            assert node.header.counts==ref.header.counts and node.header.bitmap==ref.header.bitmap
            assert {s:v.state.size for s,v in node.queues.items()}=={s:v.state.size for s,v in ref.queues.items()}
        for q in (0,1,part[0].key,rng.getrandbits(32)):
            for latest in (False,True):
                lo,hi=len(rows)//4,len(rows)
                ans=comp.read(p,archive.state,len(rows),q,lo,hi,latest,archive.open(q,lo,hi,latest))
                expect=tuple(v for v in rows if v.key==q and lo<=v.position<hi)
                assert ans==(expect[-1:] if latest else expect)
                checks+=1
    assert releases
    return dict(rows=len(rows),queries=checks,checked_corrupt_releases=releases)


if __name__=="__main__":
    print(check(None))
    print(check(reference()))
