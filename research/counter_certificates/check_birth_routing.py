"""Independently check the topology-only historical routing representation and its exact fixed-tree count."""

from collections import Counter,defaultdict
from itertools import product,permutations
from math import comb
from pathlib import Path
from random import Random
from types import SimpleNamespace
import json

from rank_clock_archive import Routing,encode as rank_encode
from succinct_birth_routing import HEADER,NAMES,Router,encode
from vindex_dated_plan import NativePlan

AREA=Path('tmp/rank-clock-audit-2026-11-24')


def original(frames):
    # Rebuild the historical Patricia at every date using only the keys born
    # so far. This direct oracle has no preferred-chain or activation indexes.
    live={};records=defaultdict(list);roots=[None];keys=set()
    for date,frame in enumerate(frames,1):
        for k in frame:
            site=('leaf',k);records[site].append((date,None));live[k]=(site,len(records[site])-1);keys.add(k)
        def node(items):
            if len(items)==1:return live[items[0]]
            b=(items[0]^items[-1]).bit_length()-1;split=next(i for i,k in enumerate(items) if k>>b&1)
            c=(node(items[:split]),node(items[split:]));u=('fork',items[0]>>(b+1),b)
            if not records[u] or records[u][-1][1]!=c:records[u].append((date,c))
            return u,len(records[u])-1
        roots.append(node(sorted(keys)) if keys else None)
    sites=sorted(records,key=lambda s:(s[0]!='fork',s));f=sum(s[0]=='fork' for s in sites);bstarts=[];leaves=[];labels=[];dates=[];address={};pairs=[]
    J=sum(len(records[s]) for s in sites[:f]);start=0
    for i,site in enumerate(sites):
        if i<f:bstarts.append(start)
        else:leaves.append(start-J)
        series=records[site];dates.append([e for e,_ in series]);labels.extend([i]*len(series));address[site]=start;start+=len(series)
    def ref(p):return address[p[0]]+p[1]
    for site in sites[:f]:pairs.extend((ref(l),ref(r)) for _,(l,r) in records[site])
    return SimpleNamespace(site_epochs=dates,site_of=labels,branch_starts=bstarts,leaf_starts=leaves,branch_rows=J,pairs=pairs,
                           root_ids=[0 if p is None else 1+ref(p) for p in roots])


def verified(plan):
    wire,permutation=encode(plan);router=Router(wire);V=len(plan.site_of);S=len(plan.site_epochs);F=len(plan.branch_starts);R=len(plan.root_ids);J=len(plan.pairs)
    assert sorted(permutation)==list(range(V))
    for i,value in enumerate(plan.root_ids):assert router.root(i)==(permutation[value-1] if value else None)
    for i,(l,r) in enumerate(plan.pairs):assert router.children(permutation[i])==(permutation[l],permutation[r])
    bits=sum(v.n for v in router.v.values());bound=6*S+4*F+2*V+6*J+7*R
    assert bits<=bound and len(wire)<=HEADER.size+(bits+7*len(NAMES))//8
    return wire,dict(sites=S,leaf_versions=V-J,fork_versions=J,root_versions=R,
                     wire=len(wire),bits=bits,bound_bits=bound,components={k:v.n for k,v in router.v.items()})


def literal_rank_checks():
    r=Random(39162);trials=0
    for n in (0,1,7,8,31,32,63,64,127,128,129,255,256,257,511,512,513):
        for variant in range(6):
            v=n+max(1,n//3);sites=[i//7 for i in range(v)];vals=[0,v-1];pairs=[]
            for _ in range(n):
                for s in (0,1):
                    pick=r.randrange(7);vals[s]=r.randrange(v) if pick<variant else (vals[s]+1)%v if pick<6 else vals[s]
                pairs.append(tuple(vals))
            for layout in ('global','local'):
                blob=rank_encode(pairs,sites,range(0,n,7),layout=layout);extra=b'!'+blob+b'END';seen=[]
                def read(off,size):seen.append((off,size));return extra[off:off+size]
                view=Routing.from_reader(read,offset=1);assert view.header_bytes+view.clock_bytes+view.bias_bytes==len(blob)==view.size
                assert [view.children(i) for i in range(n)]==pairs and all(1<=a<=a+b<=len(blob)+1 for a,b in seen)
                assert [Routing.from_wire(blob).children(i) for i in range(min(n,2))]==pairs[:2];trials+=1
    return trials


def census():
    # Four fixed preregistered logical leaves. Every epoch can update any
    # subset, including the empty set; updates have distinguishable content.
    by=Counter();E=4
    for events in product(range(16),repeat=E):
        by[tuple(sum(bool(x&mask) for x in events) for mask in (15,3,12,1,2,4,8))]+=1
    def price(k,a,b):return comb(k,k-a)*comb(a,k-b)
    for (root,l,r,a,b,c,d),frequency in by.items():
        assert frequency==comb(E,root)*price(root,l,r)*price(l,a,b)*price(r,c,d)
    return len(by),sum(by.values())


def small():
    tests=0
    for D,E in [(3,3),(4,2)]:
        sets=[[k for k in range(D) if mask>>k&1] for mask in range(1<<D)]
        for f in product(sets,repeat=E):verified(original(f));tests+=1
    keys=(0,1,3,7,15)
    for order in permutations(keys):
        verified(original([[a] for a in order]+[[],keys,[order[-1]]]));tests+=1
    r=Random(882)
    for _ in range(300):
        n=r.randrange(1,18);pool=r.sample(range(1<<12),n);frames=[r.sample(pool,r.randrange(n+1)) for _ in range(r.randrange(1,16))];verified(original(frames));tests+=1
    print('micro',tests, 'literal layouts',literal_rank_checks(),'event tables/calendars',census(),flush=True)


def real():
    AREA.mkdir(parents=True,exist_ok=True);result={}
    for name in ('sabre8192','go49152','argon24576','go262144'):
        source=Path('tmp/vindex-stateless-map-2026-11-24/native') if name=='go262144' else Path('tmp/trillian-external-audit-2026-11-23')/name/'dated'
        plan=NativePlan(source);wire,data=verified(plan);(AREA/(name+'.birth-routing')).write_bytes(wire);result[name]=data
        print(name,data['wire'],data['fork_versions'],data['root_versions'],flush=True)
    (AREA/'birth-routes.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':small();real()
