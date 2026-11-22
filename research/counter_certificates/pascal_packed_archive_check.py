"""Check native range and gap bounds under adversarial packed-array updates and altered source proofs."""

from functools import lru_cache
from hashlib import sha256
import json
from random import Random

from adjacent_guard_capacity import build,capacity,minimum
from pascal_packed_archive import PackedArchive
from pascal_packed_archive_evidence import geometry
import pascal_packed_archive_link as link
from pascal_range_index import parameters,worst_runs
from snapshot_hash_archive import Archive


def atom(k,p):
    return k,p,sha256(p.to_bytes(8,'big')).digest()


def capacities():
    @lru_cache(None)
    def profiles(n):
        if n==1:
            return {(0,0,0)}
        return {(1+l,1+y,1+max(u,v,r+x)) for m in range(1,n)
                for l,r,u in profiles(m) for x,y,v in profiles(n-m)}
    def join(a,b):
        l,r,u=a
        x,y,v=b
        return 1+l,1+y,1+max(u,v,r+x)
    for n in range(1,22):
        assert minimum(n)==min(x[2] for x in profiles(n))==build([(0,0,0)]*n,join)[2]
    return [capacity(h) for h in range(18)]


def histories():
    checks=0
    summaries=[]
    for pattern in ('leftmost','rightmost','bit-reversed','shuffled'):
        n=1024
        order=list(range(n))
        if pattern=='leftmost':
            order.reverse()
        if pattern=='bit-reversed':
            order.sort(key=lambda i:int(f'{i:010b}'[::-1],2))
        if pattern=='shuffled':
            Random(2881).shuffle(order)
        for groups in (0,1,2,4,16):
            a=PackedArchive('adjacent' if not groups else 'range',groups=groups or 1)
            oldroots=[]
            for p,k in enumerate(order):
                head=a.publish(p+1,[atom(k,p)])
                assert a.blocks==1 or min(a.counts[a.blocks:])>=a.width//4
                if p<16 or (p+1)%127==0:
                    stat=geometry(head.page)
                    if not groups:
                        cap=minimum(a.blocks)+max(4,minimum(a.width)+2)
                        assert stat['worst_gap_joins']<=cap
                    elif groups==1:
                        assert stat['worst_interval_hidden']<=sum(parameters(a.capacity))
                    if groups and p<24:
                        m=min(a.capacity,groups)
                        height=sum(parameters((a.capacity+m-1)//m))
                        got,_=worst_runs(head.page,groups)
                        assert got<=m-1+2*groups*((height+1)//2)
                    oldroots.append((len(a.heads)-1,stat))
                    checks+=1
            assert all(geometry(a.snapshot(i).head.page)==stat for i,stat in oldroots)
            summaries.append(dict(pattern=pattern,groups=groups,slots=sum(w['scanned_slots'] for w in a.work),
                                  hashes=sum(w['internal_hashes'] for w in a.work)))
    return checks,summaries


def invalid():
    old=Archive()
    new=PackedArchive()
    rows=[atom(k,p) for p,k in enumerate((4,6,1,3,0,2,5,7,8))]
    h=old.publish(9,rows)
    t=new.publish(9,rows)
    w=link.build(old.snapshot(1),new.snapshot(1))
    assert w and link.read(h,w)==(t.count,t.digest)
    bad=[w[:-1],w+b'x',b'Z'+w[1:],w[:11]+bytes([w[11]^1])+w[12:],
         w[:12]+bytes(8)+w[20:],w[:20]+bytes([w[20]^1])+w[21:],w[:-1]+bytes([w[-1]|128])]
    for message in bad:
        try:
            link.read(h,message)
        except ValueError:
            continue
        raise AssertionError('invalid original root equivalence proof accepted')
    return len(bad)


if __name__=='__main__':
    checks,stats=histories()
    print(json.dumps(dict(adjacent_capacities=capacities(),checked_issued_shapes=checks,
                          corrupt_proofs_rejected=invalid(),work=stats),sort_keys=True))
