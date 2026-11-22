"""Check the exact closing boundaries, causal live states, malformed input and all prior window answers."""

import json

from ct_cold_disclosure import TreeHash
from online_range_covers import OnlineRangeCovers
from pascal_packed_archive_link import build as rebracket,read as read_bracketing
from pascal_range_index import Layout,exact_height
from snapshot_hash_archive import read
from sorted_batch_edit import generate,verify


def reject(f):
    try:
        f()
    except ValueError:
        return
    raise AssertionError('invalid original range cover operation accepted')


def checked(raw,groups,ends):
    rows=[(k,i,TreeHash.leaf(raw[i])) for i,ks in sorted(groups.items()) for k in ks]
    counts=[sum(p<i for _,p,_ in rows) for i in range(len(raw)+1)]
    events=[]
    def witness(e):
        a,b=e.before.head,e.after.head
        if e.kind=='advance':
            want=[v for v in rows if a.size<=v[1]<b.size]
            assert sorted(e.rows)==sorted(want)
            proof=generate(e.before,e.after,e.rows)
            assert verify(a,b.size,e.rows,proof)==(b.count,b.digest)
        else:
            assert not e.rows and a.size==b.size
            assert read_bracketing(a,rebracket(e.before,e.after))==(b.count,b.digest)
            exact=Layout([v for v in rows if v[1]<b.size],mode='exact')
            assert exact.digest==b.digest and exact.worst_interval()[0]==e.band
        events.append((e.kind,a.size,b.size,a.count,b.count,e.band,b.digest.hex()))
    writer=OnlineRangeCovers(on_step=witness)
    old=0
    count=0
    for size in ends:
        frame=[v for v in rows if old<=v[1]<size]
        writer.publish(size,frame[::-1],pin=TreeHash.leaf(raw[size-1]))
        assert len(writer.chunk.heads)==1 and not writer.chunk.work
        for n in range(size+1):
            qs=[(k,lo,hi,last) for k in (0,1,7,300) for lo in range(n+1)
                for hi in range(lo,n+1) for last in (False,True)]
            cover,packet=writer.prove(n,qs,raw)
            assert cover.band==exact_height(counts[n]) and cover.head.size<=size
            got=read(cover.head,qs,packet)
            for query,answer in zip(qs,got,strict=True):
                k,lo,hi,last=query
                truth=tuple((i,raw[i]) for i in range(lo,hi) if k in groups.get(i,()))
                assert answer==(truth[-1:] if last else truth)
            count+=len(qs)
        old=size
    reject(lambda:writer.cover_for(size+1))
    reject(lambda:writer.prove(size,[(1,0,size+1,False)],raw))
    live_before=writer.current.head
    reject(lambda:writer.publish(size+1,[(0,size,bytes(32)),(0,size,bytes(32))]))
    assert writer.current.head is live_before
    current,work=writer.seal()
    assert writer.chunk is None and current==writer.cover_for(size) and current.exact
    reject(lambda:writer.publish(size+1,[]))
    expected=[i for i in range(size) if exact_height(counts[i])!=exact_height(counts[i+1])]+[size]
    assert [c.head.size for c in writer.closed]==expected
    for c in writer.closed:
        assert c.head.digest==Layout([v for v in rows if v[1]<c.head.size],mode='exact').digest
    return dict(checked_windows=count,raw_cuts=expected,events=events,seal_joins=work['freeze_joins'])


if __name__=='__main__':
    raw=[str(i).encode() for i in range(18)]
    a=checked(raw,{2:[1],4:[1,7,8,9],5:list(range(30)),13:[7],16:[4,5,1]},
              [1,2,6,9,15,18])
    b=checked(raw,{2:[1],4:[1,7,8,9],5:list(range(30)),13:[200,201,202,203],17:[4,5,1]},
              [1,2,6,9,15,18])
    assert [v for v in a['events'] if v[2]<=9]==[v for v in b['events'] if v[2]<=9]
    empty=checked(raw,{},[3,18])
    def stopped(_):
        raise RuntimeError('test observer unavailable after atomic source commit')
    recovery=OnlineRangeCovers(on_step=stopped)
    try:
        recovery.publish(2,[(k,1,TreeHash.leaf(raw[1])) for k in range(4)])
    except RuntimeError:
        assert recovery.ledger[-1].size==2 and recovery.current.head.count==4
    else:
        raise AssertionError('source observer failure was lost')
    recovery.on_step=None
    assert recovery.publish(3,[]).head.count==4
    print(json.dumps(dict(common_states_before_foreign_tail=True,committed_source_after_observer_failure=True,
                          first=a,alternate=b,empty=empty),sort_keys=True))
