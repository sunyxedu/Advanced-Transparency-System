"""Exercise actual sampled local catalogs and every immutable packed range root under moving chunk labels."""

from hashlib import sha256
import json
from math import comb,isqrt
from random import Random
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from pascal_chunk_archive import Chunk,ChunkArchive,ChunkView,Native,Plan,stat_row
from pascal_packed_archive_evidence import geometry
import pascal_packed_archive_link as link
from snapshot_hash_archive import Archive,occurrence,read


def sampled():
    width=256
    t=0
    while comb(t,t//2)<2*width:
        t+=1
    plans={a:Plan(width,t,a,isqrt(t**3)) for a in range(t+1) if comb(t,a)>=width}
    phase=SimpleNamespace(width=width,plans=plans,eager=False)
    keys=list(range(179))
    Random(55).shuffle(keys)
    def atom(k):
        h=sha256(k.to_bytes(4,'big')).digest()
        return Native(1,occurrence(k,k,h),(k,k),(k,k))
    rows=sorted((atom(x) for x in keys[:84]),key=lambda v:v.first)
    stat=stat_row()
    chunk=Chunk(phase,rows,stat)
    assert all(1<len(p.kept)<=1+2*width*(t+1)//p.threshold for p in plans.values())
    originals=[]
    for i,v in enumerate(keys[84:]):
        chunk.insert(atom(v),stat)
        if i in (0,1,9,29,58,94):
            for q in plans:
                ref=chunk.frozen(q,stat)
                verifier=ChunkView(None,None)
                x=verifier.resolve(ref)
                assert x.count==85+i and x.first==chunk.first and x.last==chunk.last
                originals.append(ref)
    for ref in originals:
        assert ChunkView(None,None).resolve(ref).digest==ref.digest
    return dict(slots=width,flavors=len(plans),samples=sum(len(p.kept) for p in plans.values()),
                verified_all_shape_roots=len(originals),split_threshold=isqrt(t**3),charges=stat)


def histories():
    rng=Random(1971)
    keys=list(range(576))
    raw=[i.to_bytes(4,'big') for i in keys]
    rng.shuffle(keys)
    records=[(k,i,TreeHash.leaf(raw[i])) for i,k in enumerate(keys)]
    old=Archive()
    lazy=ChunkArchive()
    eager=ChunkArchive(eager=True)
    ends=[1,8,9,10,19,41,80,120,125,133,256,258,333,479,503,520,544,550,576]
    begin=0
    for end in ends:
        for a in (old,lazy,eager):
            a.publish(end,records[begin:end])
        begin=end
    witnesses=0
    for i,end in enumerate(ends,1):
        view=lazy.snapshot(i)
        reference=old.snapshot(i)
        assert view.head.digest==eager.heads[i].digest
        assert link.read(reference.head,link.build(reference,view))==(end,view.head.digest)
        assert geometry(view.head.page,view.resolve)['worst_interval_hidden']<=lazy.work[i-1]['height']
        for k in (0,1,4,19,34,200,450,578):
            q=[(k,0,end,False),(k,0,end,True)]
            expected=[(p,raw[p]) for rt,p,_ in records[:end] if rt==k]
            assert read(view.head,q,view.prove(q,raw))==(tuple(expected),tuple(expected[-1:]))
            witnesses+=1
    moves=sum(r['pointer_flavor_changes'] for r in lazy.work)
    assert moves>0 and sum(r['internal_hashes'] for r in lazy.work)<sum(r['internal_hashes'] for r in eager.work)
    return dict(native_cut_pairs=len(ends),questions=witnesses,actual_changed_flavor_moves=moves,
                historical_storage=lazy.storage())


if __name__=='__main__':
    print(json.dumps(dict(sampled=sampled(),histories=histories()),sort_keys=True))
