"""Validate every authenticated mask, including false positives and old cutoffs containing no hit."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import compact_packet_directory as comp
import packet_directory as pd
from check_vindex_history import rejected
from packet_filters import reference
from packet_runs import Geometry,Row


def check():
    f=reference()
    p=pd.Profile(32,2,Geometry.make((4,4)),True,True,True,True,f)
    secure,plain=comp.Archive(p),comp.Archive(replace(p,filters=None))
    rng=Random(8199)
    pool=[i<<21 for i in range(192)]+[rng.getrandbits(32) for _ in range(100)]
    wrong=next(v for v in range(1,10000) if f.bit(v)==f.bit(0) and v not in pool)
    rows=[]
    omitted=opened=checks=0
    for step in range(115):
        part=[]
        for _ in range(1+step%16):
            i=len(rows)
            k=rng.choice([0,0,1,rng.choice(pool)])
            row=Row(k,i,sha256(i.to_bytes(4,"big")).digest())
            part.append(row)
            rows.append(row)
        old=secure.state
        order,call=secure.add_block(part)
        assert comp.update_block(p,old,part,order,call)==secure.state
        plain.add_block(part)
        for node in secure.pages.values():
            for s,q in node.queues.items():
                expected=[]
                for frozen in node.ready.get(s,()):
                    content=[v for run in frozen.partial.runs for v in run.rows]+list(frozen.last.rows)
                    expected.append(f.mask(content))
                expected.append(f.mask(v for run in q.runs for v in run.rows))
                assert tuple(expected)==node.masks[s]
        for k in (0,1,wrong,rng.choice(pool),rng.getrandbits(32)):
            lo,hi = len(rows)//4, 3*len(rows)//4
            last=bool(step%2)
            ev=secure.open(k,lo,hi,last)
            got=comp.read(p,secure.state,len(rows),k,lo,hi,last,ev)
            assert got==comp.read(plain.profile,plain.state,len(rows),k,lo,hi,last,plain.open(k,lo,hi,last))
            for j,v in enumerate(ev.levels):
                if v.page is None or v.page.cell is None:
                    continue
                for i,item in enumerate(v.page.pending):
                    if item is None:
                        omitted+=1
                    else:
                        opened+=1
                        if opened%37==1:
                            wrong_parts=v.page.pending[:i]+(None,)+v.page.pending[i+1:]
                            bad=replace(v,page=replace(v.page,pending=wrong_parts))
                            rejected(comp.read,p,secure.state,len(rows),k,lo,hi,last,
                                     replace(ev,levels=ev.levels[:j]+(bad,)+ev.levels[j+1:]))
            checks+=1
    assert opened and omitted
    return dict(rows=len(rows),queries=checks,negative_components_skipped=omitted,positive_components_opened=opened,
                colliding_absent_key=wrong)


if __name__=="__main__":
    print(check())
