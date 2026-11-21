"""Check the source-order invariant, distinct recency ranks and independent authenticated transitions."""

from hashlib import sha256
import json
from math import log2
from random import Random

from check_causal_graph_log import reject
from working_set_levels import Archive, Suite, slots_of


def tag(k,t):
    return sha256(k.to_bytes(8,'big')+t.to_bytes(8,'big')).digest()


def run(batches):
    s=Suite(sha256(b'live grouped row test').digest(),18)
    a=Archive(s)
    verifier=Suite(s.scope,s.bits)
    order=[]
    pointers={}
    positions=0
    crossed=0
    largest=0
    sparse=0
    examples=0
    for n,keys in enumerate(batches,1):
        assert len(keys)==len(set(keys))
        removed=[pointers[k] for k in keys if k in pointers]
        added=[tag(k,n) for k in keys]
        root,count=a.root,len(order)
        oldlevels={v:j for v,(j,_) in a.locations.items()}
        loc,wire=a.move(removed,added)
        assert verifier.verify_move(root,count,loc,added,wire)==a.root
        if added:
            reject(lambda:verifier.verify_move(root,count,loc,added,wire+b'x'))
            if loc:
                altered=loc.copy()
                j,slot,v=loc[0]
                altered[0]=(j,slot,sha256(v).digest())
                reject(lambda:verifier.verify_move(root,count,altered,added,wire))
        gone=set(removed)
        order=list(reversed(added))+[v for v in order if v not in gone]
        pointers.update(zip(keys,added,strict=True))
        actual=[]
        for j,lv in enumerate(a.levels):
            cells=slots_of(lv,j+1)
            assert len(cells)==lv.extent<=2<<j
            actual.extend(v for v in cells if v is not None)
        assert order==actual and set(order)==a.locations.keys()
        if added:
            change=sum(a.locations[v][0]-j for v,j in oldlevels.items() if v in a.locations)
            assert change>=a.stats['deep_arrivals']
            phi=lambda locations: sum(2+log2(1+len(locations))-level for level in locations.values())
            potential=phi({v:j for v,(j,_) in a.locations.items()})-phi(oldlevels)
            z=len(loc);f=len(keys)-z
            ranks={v:i+1 for i,v in enumerate(old_order)} if n>1 else {}
            oldest=max((ranks[v] for v in removed),default=0)
            budget=(len(keys)+(z*log2(1+oldest/z) if z else 0)
                    +(f*log2(1+len(order)/f) if f else 0))
            assert a.stats['deep_arrivals']+potential<=8*budget+1
            crossed+=a.stats['deep_arrivals'];sparse+=a.stats['sparse_levels']
            largest=max(largest,a.stats['deep_arrivals'] if len(keys)==1 else 0)
        for rank,v in enumerate(order):
            j=a.locations[v][0]
            assert j==0 or rank>=1<<(j-1)
            if rank<3 or rank+1==len(order) or rank%19==7:
                proof=a.opening(v)
                verifier.verify(a.root,len(order),v,proof)
                reject(lambda:verifier.verify(a.root,len(order),sha256(v).digest(),proof))
                positions+=1
        old_order=order
        examples+=1
    original=dict(a.locations)
    reject(lambda:a.move([tag(9999,9999)],[tag(9999,1)]))
    assert a.locations==original
    return dict(publications=examples,checked_positions=positions,distinct_keys=len(pointers),
                deep_demotions=crossed,largest_singleton_spill=largest,sparse_tier_patches=sparse)


if __name__=='__main__':
    rng=Random(72896)
    trace=[[], *[[i] for i in range(260)]]
    trace += [rng.sample(range(260),rng.choice([1,2,5,12,31,63])) for _ in range(90)]
    trace += [[1,2]]*15+[[]]
    print(json.dumps(run(trace)))
