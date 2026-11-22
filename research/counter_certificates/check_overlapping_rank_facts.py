"""Check exact rank consequences and detached BI statements under genuine authored old roots."""

import json
from random import Random

from check_rank_payload_cover import audited_history, project, source_record
from ct_balance_log import route
import external_prefix_caps as caps
from overlapping_rank_facts import Facts, StatelessPolicy, verify_bi
from rank_envelope_batch import Demand
from rfc_catalog_query import consistency_path, inclusion_path


def reject(f):
    try:
        f()
    except ValueError:
        return
    raise AssertionError("accepted a false or unsupported original key claim")


def brute():
    rng=Random(1937)
    tested=0
    for n in range(1,8):
        candidates=[tuple((mask & ((1<<i)-1)).bit_count() for i in range(n+1)) for mask in range(1<<n)]
        for actual in candidates:
            f=Facts(n)
            for _ in range(5):
                l=rng.randrange(n)
                r=rng.randrange(l+1,n+1)
                actual_delta=actual[r]-actual[l]
                if rng.randrange(2):
                    f.equal(l,r,actual_delta)
                else:
                    f.add(l,r,rng.randrange(actual_delta+1),rng.randrange(actual_delta,r-l+1))
            points=tuple(range(n+1))
            matching=[v for v in candidates if all(mi<=v[r]-v[l]<=ma for l,r,mi,ma in f.bounds)]
            for suggestion in (None,actual):
                value,component=f.solve(points,suggestion)
                for l in range(n+1):
                    for r in range(l,n+1):
                        possible={v[r]-v[l] for v in matching}
                        assert (component[l]==component[r]) == (len(possible)==1)
                        if len(possible)==1:
                            assert possible=={value[r]-value[l]}
                        tested+=1
    bad=Facts(2)
    bad.equal(0,2,0)
    bad.equal(0,1,1)
    reject(lambda:bad.check([]))
    return tested


def release(archive, i, key, splits=None):
    n=archive.states[i].state.size
    path=caps.decode(archive.query(i,n,key,0,0,False))[3]
    return archive.issuance(i),path,({} if splits is None else splits)


def raw_at(tree,raw,p):
    return p,raw[p],inclusion_path(tree.at(len(raw)),p)


def historical():
    names={0:(b"k",),2:(b"k",),5:(b"k",),7:(b"other",)}
    raw=[source_record(i,names.get(i,())) for i in range(8)]
    tree,pins,arch,source=audited_history(raw,(3,6,8))
    first,second,final=(release(arch,i,b"k") for i in (1,2,3))
    gap=((6,pins[6],3,5,False),)
    answers,ranks=verify_bi(source,b"k",[first,second],gap,(),())
    assert answers==((),) and verify_bi(source,b"k",[first,second],gap,(),(),potential=ranks)[0]==answers
    inside=((6,pins[6],4,5,False),)
    assert verify_bi(source,b"k",[first,second],inside,(),())[0]==((),)
    reject(lambda:verify_bi(source,b"k",[second],inside,(),()))
    reject(lambda:verify_bi(source,b"k",[second],gap,(),()))
    reject(lambda:verify_bi(source,b"k",[first,second],gap,(),(),potential=tuple(0 for _ in ranks)))
    node=arch.base.index.ends[route(b"k")].top.history
    assert Demand([(6,3,5,False)],(),{6:pins[6]}).uncertain(node.ref)
    children=tuple(c.ref for c in node.children)
    opened=release(arch,2,b"k",{(0,1):children})
    assert verify_bi(source,b"k",[opened],gap,(),())[0]==((),)
    bad=release(arch,2,b"k",{(0,1):tuple(reversed(children))})
    reject(lambda:verify_bi(source,b"k",[bad],gap,(),()))

    record=raw_at(tree,raw,2)
    query=((8,pins[8],2,3,False),)
    # Raw inclusion alone gives the original bytes. It does not give the key bit.
    reject(lambda:verify_bi(source,b"k",[final],query,(2,),(record,)))
    policy=StatelessPolicy(source[0].policy,project)
    assert verify_bi(source,b"k",[final],query,(2,),(record,),policy=policy)[0]==(((2,raw[2]),),)
    reject(lambda:verify_bi(source,b"k",[final],query,(2,),(record,),policy=StatelessPolicy(bytes(32),project)))
    reject(lambda:verify_bi(source,b"k",[first,final],query,(2,),((2,b"changed",record[2]),)))
    mixed=((3,pins[3],1,3,True),(6,pins[6],2,6,False),(6,pins[6],3,5,True))
    data=(record,raw_at(tree,raw,5))
    expected=(((2,raw[2]),),((2,raw[2]),(5,raw[5])),())
    assert verify_bi(source,b"k",[first,second],mixed,(2,5),data)[0]==expected
    # Arbitrary original prefix between two known application issuances.
    head=tree.at(4).root
    bridge=(4,head,consistency_path(tree.at(8),4))
    q=((4,head,1,4,True),)
    assert verify_bi(source,b"k",[first,second],q,(2,),(record,),bridges=(bridge,))[0]==(((2,raw[2]),),)
    return dict(original_cuts=tuple(pins),saved_posting_forks=1,old_rank_potential=ranks)


def fully_classified():
    keys={i:(b"k",) for i in range(0,64,2)}
    raw=[source_record(i,keys.get(i,())) for i in range(80)]
    tree,pins,arch,source=audited_history(raw,(64,80))
    key=b"k"
    positions=tuple(keys)
    originals=tuple(raw_at(tree,raw,i) for i in positions)
    old=release(arch,1,key)
    req=((64,pins[64],0,64,False),)
    reject(lambda:verify_bi(source,key,[old],req,positions,originals))
    answers,ranks=verify_bi(source,key,[old],req,positions,originals,
                            policy=StatelessPolicy(source[0].policy,project))
    assert answers==(tuple((p,raw[p]) for p in positions),)
    d=Demand([(64,0,64,False)],positions,pins)
    todo=[arch.base.index.ends[route(key)].top.history]
    mandatory=0
    while todo:
        node=todo.pop()
        if d.uncertain(node.ref):
            mandatory+=1
            todo.extend(node.children)
    assert mandatory==len(positions)//2-1
    return dict(raw_positions=len(positions),header_only_mandatory_forks=mandatory,
                reused_stateless_classification_forks=0,compressed_rank_coordinates=len(ranks))


if __name__=="__main__":
    print(json.dumps(dict(exhaustive=brute(),old=historical(),stateless=fully_classified()),sort_keys=True))
