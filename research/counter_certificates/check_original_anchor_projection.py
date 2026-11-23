"""Exhaust native opening forests and test the sparse-result raw-binding bounds under genuine RFC digests."""

from random import Random

from ct_cold_disclosure import TreeHash
from original_anchor_projection import anchor_digest,assemble,optimize
from rank_page_cover import Directory,split_size


def spans(lo,n):
    yield lo,n
    if n>1:
        left=split_size(n)
        yield from spans(lo,left)
        yield from spans(lo+left,n-left)


def brute(n,targets,weights,fixed=None):
    a,b,c=weights
    nodes=list(spans(0,n));root=nodes[0]
    inners=[s for s in nodes if s[1]>1]
    parents={root:None}
    for s in inners:
        lo,size=s;left=split_size(size)
        parents[lo,left]=parents[lo+left,size-left]=s
    best=float('inf')
    for mask in range(1<<len(inners)):
        active={(i,1) for i in targets}
        active.update(s for j,s in enumerate(inners) if mask>>j&1)
        purchased={s for s in active if s!=root and parents[s] not in active}
        if fixed is not None and not purchased<=set(fixed):continue
        required={s for s in nodes if s!=root and parents[s] in active and s not in active}
        if fixed is not None:required.update(s for s in fixed if s!=root and s not in active)
        price=b*len(required)+c*mask.bit_count()
        best=min(best,price+(a*len(purchased) if fixed is None else 0))
    return best


def run():
    rng=Random(667);cases=0;reads=0
    for n in range(1,9):
        bodies=[bytes([n,i,71]) for i in range(n)]
        directory=Directory(TreeHash,True)
        for v in bodies:directory.append_leaf(TreeHash.leaf(v))
        source=directory.at(n)
        for mask in range(1<<n):
            targets=tuple(i for i in range(n) if mask>>i&1)
            weights=rng.choice(((1,2,0),(3,1,0),(2,4,1),(0,1,3),(2,0,1)))
            optimum=optimize(n,targets,anchor_cost=weights[0],word_cost=weights[1],join_cost=weights[2])
            assert optimum.cost==brute(n,targets,weights)
            fixed=optimum.anchors
            assert optimize(n,targets,word_cost=2,join_cost=1,fixed=fixed).cost==brute(n,targets,(0,2,1),fixed)
            expected=anchor_digest(n,fixed,source.subroot)
            for selected in (targets,targets[::2],targets[-1:],()):
                path=optimize(n,selected,fixed=fixed);words=[source.subroot(*s) for s in path.words]
                visible=[bodies[i] for i in selected]
                assert assemble(n,selected,source.root,expected,visible,fixed,words)==tuple(zip(selected,visible))
                if visible:
                    bad=[visible[0]+b'?',*visible[1:]]
                    try:assemble(n,selected,source.root,expected,bad,fixed,words)
                    except ValueError:pass
                    else:raise AssertionError('accepted a changed original body')
                reads+=1
            cases+=1
    print(cases,'exhaustive source masks;',reads,'authentic whole and partial raw reads')


if __name__=='__main__':run()
