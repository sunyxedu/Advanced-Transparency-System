"""Test true historical current-head sets, native proofs and routing against a stable positional tree."""

from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

from lifetime_transpose import History,Native,verify,check_birth
from packed_digit_runs import require


AREA=Path('tmp/lifetime-transpose-2026-11-23')


def token(x):return sha256(str(x).encode()).digest()


def lifetimes(frames):
    active={};out=[]
    for t,rows in enumerate(frames):
        for k,h in rows.items():
            if k in active:
                a,old=active[k];out.append((a,t,k,old))
            active[k]=t,h
    out.extend((a,len(frames),k,h) for k,(a,h) in active.items())
    return tuple(sorted(out,key=lambda v:(v[0],v[2])))


def stable(frames):
    keys=sorted({k for rows in frames for k in rows});rank={k:i for i,k in enumerate(keys)}
    n=1<<max(0,(len(keys)-1).bit_length());nodes=[0]*(2*n)
    native=Native();roots=[]
    for f in frames:
        updates=set()
        for k,h in f.items():
            i=n+rank[k];nodes[i]=native.leaf(k,h)
            if i>1:updates.add(i//2)
        while updates:
            following=set()
            for i in updates:
                nodes[i]=native.merge(nodes[2*i],nodes[2*i+1])
                if i>1:following.add(i//2)
            updates=following
        roots.append(nodes[1])
    return native,roots


def bounds(rows,query_all=True):
    lives=lifetimes(rows);keys=sorted({x[2] for x in lives})
    if not keys:keys=[token('unseen')]
    native,roots=stable(rows);stats={}
    for method in ('dyadic','sqrt','alon'):
        h=History(len(rows),lives,method=method);expected={};count=0;steps=0;has_changed=False
        for t,frame in enumerate(rows):
            expected.update(frame)
            require(h.roots[t].count==len(expected),'incorrect native size')
            check=keys if query_all else list(dict.fromkeys([*list(frame)[:4],keys[t%len(keys)],token('absent')]))
            for k in check:
                item=h.open(t,k);birth=check_birth(len(h.keys),h.births.root(),k,h.birth_open(k))
                require((birth is not None and birth<=t)==(k in expected),'missing historical birth/absence')
                if k in expected:
                    require(verify(h.roots[t],k,item)==expected[k],'wrong historical incidence')
                    steps+=len(item[2])
                    if not has_changed:
                        try:verify(h.roots[t],k,(k,token('different'),item[2]))
                        except ValueError:has_changed=True
                        else:raise AssertionError('false original head')
                else:require(item is None,'fictitious future head')
                count+=1
        stats[method]=dict(native_distinct_joins=len(h.native.pairs),used_forward_nodes=h.used_forward,
            full_forward_nodes=len(h.forward.pairs),native_height=max(h.native.height[j] for j in h.current),
            point_queries=count,proof_siblings=steps)
    return dict(lifetimes=len(lives),epochs=len(rows),keys=len(set(x[2] for x in lives)),stable_joins=len(native.pairs),
                stable_height=max(native.height[r] for r in roots),trees=stats)


def random_source(d,e,seed):
    rng=Random(seed);keys=[token(('key',i)) for i in range(d)];frames=[{k:token(('initial',k)) for k in keys}]
    for t in range(1,e):
        m=rng.randrange(0,min(8,d)+1);frames.append({k:token((k,t)) for k in rng.sample(keys,m)})
    return frames


def check_ordered_shapes():
    rng = Random(8081)
    store = Native()
    powers = [store.leaf(token('weighted'), token('head'))]
    for _ in range(25):
        powers.append(store.merge(powers[-1], powers[-1]))
    for count in range(1, 100):
        items = [rng.choice(powers) for _ in range(count)]
        total = sum(store.refs[i].count for i in items)
        bits = (total - 1).bit_length() + 1
        codes = []
        before = 0
        for i in items:
            weight = store.refs[i].count
            depth = ((total - 1) // weight).bit_length() + 1
            codes.append((((2*before + weight) << depth) // (2*total)) << (bits-depth))
            before += weight

        def branching(lo, hi):
            if hi == lo + 1:
                return items[lo]
            bit = (codes[lo] ^ codes[hi-1]).bit_length() - 1
            split = next(j for j in range(lo+1,hi) if (codes[j] ^ codes[lo]) >> bit)
            return store.merge(branching(lo,split), branching(split,hi))

        require(store.ordered(items) == branching(0,count), 'changed a genuine weighted hash tree')


def run():
    check_ordered_shapes()
    cases=queries=0;k0,k1=token(0),token(1)
    for seq in product(range(4),repeat=4):
        fs=[{k:token((t,k)) for j,k in enumerate((k0,k1)) if (mask>>j)&1} for t,mask in enumerate(seq)]
        out=bounds(fs);cases+=1;queries+=sum(v['point_queries'] for v in out['trees'].values())
    examples={}
    for d,e in ((17,63),(64,128),(128,512)):
        rows=random_source(d,e,9162+e);examples[str((d,e))]=bounds(rows,False)
    D=512;E=128;rng=Random(128)
    perm=list(range(D));rng.shuffle(perm);groups=[{} for _ in range(E+1)]
    for i,k in enumerate(perm):
        a=token(k);groups[0][a]=token(('old',k));groups[1+i//4][a]=token(('new',k))
    examples['one_update_per_key']=bounds(groups,False)
    for x in [((0,1,k0,k1),(2,3,k0,k0)),((0,2,k0,k1),(1,3,k0,k0))]:
        try:History(3,x)
        except ValueError:pass
        else:raise AssertionError('accepted interrupted/overlapping key versions')
    out=dict(exhaustive_histories=cases,old_points=queries,examples=examples);AREA.mkdir(exist_ok=True,parents=True)
    (AREA/'oracle.json').write_text(json.dumps(out,indent=2)+'\n');print(out,flush=True)


if __name__=='__main__':run()
