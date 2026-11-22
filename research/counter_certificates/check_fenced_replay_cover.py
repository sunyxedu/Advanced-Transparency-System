"""Check the raw-frontier tariff with actual RFC hashes, and the mixed cut against all admissible choices."""

from dataclasses import replace
from itertools import combinations
import json
from random import Random

from check_shared_issuance_cover import reject
from ct_cold_disclosure import TreeHash
from fenced_replay_cover import Raw, solve, unfenced, verify
from monotone_graph import Reader
from rank_page_cover import split_size
from rfc_source_batch import fold


def subsets(seq):
    seq=tuple(seq)
    return (frozenset(c) for i in range(len(seq)+1) for c in combinations(seq,i))


def occurrence(root, n, bodies, prepaid, cuts, required, mandatory, *, altered=False):
    """Literal codec with one-byte tags; prepaid value bodies still require their actual hash authentication."""
    memo={}
    def hash_at(a,w):
        if (a,w) not in memo:
            if w==1:
                value=TreeHash.leaf(bodies[a])
            else:
                s=split_size(w)
                value=TreeHash.join(hash_at(a,s),hash_at(a+s,w-s))
            memo[a,w]=value
        return memo[a,w]
    def produce(a,w):
        hidden=b"\x00"+(b"" if (a,w)==(0,n) else hash_at(a,w))
        if w==1:
            opened=b"\x01"+(b"" if a in prepaid else len(bodies[a]).to_bytes(4,"big")+bodies[a])
        else:
            s=split_size(w)
            opened=b"\x01"+produce(a,s)+produce(a+s,w-s)
        reach=any(a<=p<a+w for p in required|mandatory) or any(a<c<a+w for c in cuts)
        return opened if reach or len(opened)<len(hidden) else hidden
    packet=produce(0,n)
    if altered:
        packet=packet[:-1]
    reader=Reader(packet)
    seen,hashes=set(),{}
    def read(a,w):
        tag=reader.number(1)
        if tag==0:
            value=root if (a,w)==(0,n) else reader.take(32)
        elif tag==1 and w==1:
            x=bodies[a] if a in prepaid else reader.take(reader.number(4))
            value=TreeHash.leaf(x)
            seen.add(a)
        elif tag==1:
            s=split_size(w)
            value=TreeHash.join(read(a,s),read(a+s,w-s))
        else:
            raise ValueError("bad literal tag")
        hashes[a,w]=value
        return value
    assert read(0,n)==root and required|mandatory<=seen
    reader.done()
    def prefix(a,w,cut):
        if a>=cut:
            return []
        if a+w<=cut:
            return [hashes[a,w]]
        s=split_size(w)
        return prefix(a,s,cut)+prefix(a+s,w-s,cut)
    for cut in cuts:
        assert fold(prefix(0,n,cut))==hash_at(0,cut)
    return len(packet)


def raw_checks(rng):
    tests=extra=zero=0
    for n in range(1,10):
        bodies=[rng.randbytes(2 if i%3 else 72) for i in range(n)]
        prepaid={i for i in range(n) if i%3==0}
        seed=bodies
        def mth(seq):
            if len(seq)==1:
                return TreeHash.leaf(seq[0])
            s=split_size(len(seq))
            return TreeHash.join(mth(seq[:s]),mth(seq[s:]))
        root=mth(seed)
        ends=tuple(sorted({max(1,n//2),n}))
        mandatory={n-1} if n%2==0 else set()
        def tree(cuts):
            return Raw(ends,[1 if i in prepaid else 5+len(v) for i,v in enumerate(bodies)],[0]*n,
                       lambda a,w:1 if (a,w)==(0,n) else 33,lambda a,w:1,
                       boundaries=cuts,authenticated=mandatory)
        loose,fenced=tree(()),tree(ends[:-1])
        penalty=fenced.blank-loose.blank
        crossing=[v for v,t in loose.tiles.items() if t.owner is None]
        assert sum(loose.tiles[v].increment for v in crossing)==penalty
        for demand in subsets(range(n)):
            for obj,cuts in ((loose,()),(fenced,ends[:-1])):
                size=occurrence(root,n,bodies,prepaid,cuts,demand,mandatory)
                assert size==obj.cost(demand)
                tests+=1
            diff=fenced.cost(demand)-loose.cost(demand)
            expected=sum(loose.tiles[a,w].increment for a,w in crossing if not any(a<=p<a+w for p in demand))
            assert diff==expected<=penalty
            extra+=bool(diff)
            zero+=not diff
        reject(lambda:occurrence(root,n,bodies,prepaid,ends[:-1],set(range(n)),mandatory,altered=True))
    return tests,extra,zero


def enumeration(tree,rows,frames,cells,*,cert_only=False):
    best=None
    for r in subsets(k for k,p in rows.items() if p is not None):
        for f in subsets(e for e,p in enumerate(frames) if p is not None):
            rem={t for t in cells if t[0] not in r and t[1] not in f}
            for l in subsets(t for t in rem if cells[t][1] is not None):
                raw={i for t in rem-l for a,b in cells[t][0] for i in range(a,b)}
                if cert_only and raw:
                    continue
                score=sum(rows[k] for k in r)+sum(frames[e] for e in f)+sum(cells[t][1] for t in l)+tree.cost(raw)
                if best is None or score<best:
                    best=score
    return best


def samples(rng):
    strict=separated=startup=0
    example=None
    for _ in range(120):
        n=rng.randrange(4,10)
        cut=rng.randrange(1,n)
        ends=(cut,n)
        bodies=[rng.randrange(15) for i in range(n)]
        classify=[rng.randrange(4) for i in range(n)]
        fixed={p for p in range(n) if rng.randrange(7)==0}
        def build(cuts):
            return Raw(ends,bodies,classify,lambda a,w:2 if (a,w)==(0,n) else 5,lambda a,w:1,
                       authenticated=fixed,boundaries=cuts)
        loose,sealed=build(()),build((cut,))
        rows={i:rng.choice((None,3,7,20,32)) for i in range(3)}
        frames=[rng.choice((None,4,9,30)) for _ in ends]
        cells={}
        for k in rows:
            for e,(a,b) in enumerate(zip((0,cut),ends)):
                m=rng.randrange(a,b)
                spans=[(m,rng.randrange(m+1,b+1))]
                if m>a and rng.randrange(2):
                    spans.append((a,rng.randrange(a,m+1)))
                cells[k,e]=spans,rng.choice((None,1,7,15))
        plan=solve(sealed,rows,frames,cells)
        assert verify(sealed,rows,frames,cells,plan)==enumeration(sealed,rows,frames,cells)
        reject(lambda:verify(sealed,rows,frames,cells,replace(plan,price=plan.price+1)))
        competitor=unfenced(loose,rows,frames,cells)
        assert verify(loose,rows,frames,cells,competitor,fixed_frames=competitor.frames)==competitor.price
        assert competitor.price==enumeration(loose,rows,frames,cells)
        assert 0<=plan.price-competitor.price<=sealed.blank-loose.blank
        if loose.separable:
            assert solve(loose,rows,frames,cells).price==competitor.price
            separated+=1
        public={i for limits,_ in cells.values() for a,b in limits for i in range(a,b)}
        pure=sealed.cost(public)
        pure_cert=enumeration(sealed,rows,frames,cells,cert_only=True)
        if pure_cert is not None and plan.raw and plan.price<min(pure,pure_cert):
            strict+=1
            if example is None and sealed.blank==loose.blank:
                example=dict(ends=ends,leaf=bodies,classify=classify,rows=rows,frames=frames,cells=sorted(cells.items()),
                             raw_only=pure,cert_only=pure_cert,hybrid=plan.price,chosen_rows=sorted(plan.rows),
                             chosen_frames=sorted(plan.frames),locals=sorted(plan.local),replay=sorted(plan.raw))
        fee=rng.randrange(40)
        startup+=pure<fee+plan.price
    return dict(instances=120,separable_without_explicit_boundary=separated,example=example,
                pure_wins_after_optional_fee=startup,strict_mixture_examples=strict)


def main():
    rng=Random(361792)
    checks,positive,zero=raw_checks(rng)
    windows={(0,2),(1,2),(1,3)}
    f=lambda bits:int(any(k in bits and p not in bits for k,p in windows))
    a,b={0,1},{0,2}
    assert [f(a),f(b),f(a&b),f(a|b)]==[1,0,1,1]
    return dict(literal_prices=checks,positive_fence_gap=positive,zero_fence_gap=zero,**samples(rng))


if __name__=="__main__":
    print(json.dumps(main(),sort_keys=True))
