"""Independently enumerate native multi-root verification subgraphs, including unlicensed body rejections."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from ct_cold_disclosure import TreeHash
from multihead_anchor_forest import Planner,children
from original_anchor_projection import anchor_digest
from rank_page_cover import Directory


def full_nodes(roots):
    nodes=set();todo=list(roots)
    while todo:
        v=todo.pop()
        if v in nodes:continue
        nodes.add(v)
        if v[1]>1:todo.extend(children(v))
    return nodes


def brute(targets,known,lists):
    options=set(known).union(*lists)
    inners=sorted((v for v in full_nodes(options) if v[1]>1),key=lambda v:-v[1])
    leafs={(p,1) for p in targets};best=None
    for chosen in range(1<<len(lists)):
        refs=set().union(*(vs for i,vs in enumerate(lists) if chosen>>i&1))
        for mask in range(1<<len(inners)):
            available=known|refs;needed=refs.copy();evaluated=set()
            for i,v in enumerate(inners):
                if mask>>i&1:
                    if v not in available:break
                    evaluated.add(v);new=children(v);available.update(new);needed.update(new)
            else:
                if leafs<=available:
                    sent=needed-known-leafs-evaluated
                    score=len(sent),len(evaluated)
                    if best is None or score<best:best=score
    return best


def main():
    rng=Random(39018);checks=0
    for n in range(1,9):
        rows=[sha256(bytes([i,n])).digest() for i in range(n)]
        raw=Directory(TreeHash,True)
        for v in rows:raw.append_leaf(TreeHash.leaf(v))
        for _ in range(22):
            dates=sorted({n,rng.randrange(1,n+1)})
            known={(0,e):raw.at(e).root for e in dates}
            variants=sorted(full_nodes(set(known)))
            lists=[tuple(sorted(rng.sample(variants,rng.randrange(min(3,len(variants))+1)))) for _ in range(2)]
            targets=sorted(rng.sample(range(n),rng.randrange(n+1)))
            planner=Planner(targets,known,lists)
            best=planner.solve()
            assert best.cost==brute(targets,set(known),lists)
            def value(lo,m):return raw.at(lo+m).subroot(lo,m)
            checksums=[(n,anchor_digest(n,vs,value)) for vs in lists]
            body={p:rows[p] for p in targets};wire=[value(*span) for span in best.words]
            planner.verify(best,body,known,checksums,wire)
            if body:
                p=targets[0];body[p]+=b'?'
                try:planner.verify(best,body,known,checksums,wire)
                except ValueError:pass
                else:raise AssertionError('accepted a wrong original body')
                if best.joins:
                    try:planner.verify(replace(best,joins=()),body,known,checksums,wire)
                    except ValueError:pass
                    else:raise AssertionError('accepted unlicensed original data')
            checks+=1
    print(checks,'exhaustive priced multi-root DAG comparisons and authentic SHA checks')


if __name__=='__main__':main()
