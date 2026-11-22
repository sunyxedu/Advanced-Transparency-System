"""Full-window, rank, left-boundary, absent, latest and expired-terminal tests for point-anchored chains."""

from copy import deepcopy
from itertools import combinations
from random import Random

from ct_cold_disclosure import TreeHash
from single_successor_index import Index,global_step,key_step,read_global,read_key_batch,read_rank


def reject(f):
    try:f()
    except (ValueError,IndexError,TypeError,AssertionError):return
    raise AssertionError('unauthorized successor proof accepted')


def check(raw,labels):
    triples=sorted((k,p,TreeHash.leaf(v)) for p,(v,ks) in enumerate(zip(raw,labels)) for k in ks)
    a=Index(triples);n=len(triples);size=len(raw)
    tested=0
    for i in range(n+1):
        for j in range(i,n+1):
            w=a.rank_proof(i,j,raw)
            got=read_rank(n,a.global_tree.root(),i,j,w,size)
            assert got==tuple((k,p,raw[p]) for k,p,_ in triples[i:j])
            for limit in (1,2,max(1,n)):
                improved=a.rank_proof(i,j,raw,omit=limit)
                assert len(improved[4])<=len(w[4]) and read_rank(n,a.global_tree.root(),i,j,improved,size)==got
            if i<j:
                assert len(w[-1])//32<=max(0,(n-1).bit_length())
                reject(lambda:read_rank(n,bytes(32),i,j,w,size))
                if j-i>1:
                    y=deepcopy(w);y[2].pop(0)
                    reject(lambda:read_rank(n,a.global_tree.root(),i,j,y,size))
            tested+=1
    qs={}
    for k in range(6):
        queries=[]
        for lo in range(size+1):
            for hi in range(lo,size+1):
                for last in (False,True):
                    q=(lo,hi,last)
                    queries.append(q)
                    w=a.global_window(k,*q,raw)
                    passed=read_global(n,a.global_tree.root(),k,*q,w,size)
                    honest=[(p,raw[p]) for p in range(lo,hi) if k in labels[p]]
                    assert passed==tuple(honest[-1:] if last else honest)
                    p=a.key_batch({k:[q]},raw)
                    res,c=read_key_batch(n,len(a.names),a.occ.root(),a.term.root(),{k:[q]},p,size)
                    assert res[k,*q]==passed
                    if lo<hi:
                        assert c['successor_points']+c['terminal_points']==1
                    tested+=2
        qs[k]=queries
    batch=a.key_batch(qs,raw)
    res,_=read_key_batch(n,len(a.names),a.occ.root(),a.term.root(),qs,batch,size)
    for k,jobs in qs.items():
        for lo,hi,last in jobs:
            wanted=[(p,raw[p]) for p in range(lo,hi) if k in labels[p]]
            assert res[k,lo,hi,last]==tuple(wanted[-1:] if last else wanted)
    return tested


def attacks():
    raw=[bytes([x]) for x in range(15)]; key=3
    a=Index([(key,p,TreeHash.leaf(raw[p])) for p in [0,3,5,8,13]])
    q={key:[(1,8,False)]}
    res=a.key_batch(q,raw)
    def test(p,query=q):
        read_key_batch(len(a.rows),len(a.names),a.occ.root(),a.term.root(),query,p,len(raw))
    assert test(res) is None
    # More than one element shares a window, so skipping the first true occurrence and lying about its coordinate fails.
    from compact_snapshot_hash import put_points
    bad=deepcopy(res);bad[1][0][0]=put_points([5]);bad[2]=[raw[5]]
    bad[1][0][1][1][1]=[1,a.chains[key][2]]
    reject(lambda:test(bad))
    for change in (0,1,2):
        bad=deepcopy(res)
        if change==0: bad[1][0][1][1][-1]=7
        if change==1: bad[2][0]=b'wrong payload'
        if change==2: bad[1][0][1][1][1][1]=bytes(32)
        reject(lambda:test(bad))
    for q in ({key:[(9,12,False)]},{4:[(0,15,False)]},{key:[(0,14,True)]}):
        bad=deepcopy(a.key_batch(q,raw))
        if 4 in q:bad[1][0][1][2]=(4).to_bytes(32,'big')
        else: bad[1][0][1][1][3]+=1
        reject(lambda:test(bad,q))
    # A chain excluding the input's predecessor *position* would permit this false-label attack.
    # Here the emitted transition transcript explicitly binds that position.
    old=a.chains[key][2]
    assert key_step(1,old,5,TreeHash.leaf(raw[5]))!=key_step(4,old,5,TreeHash.leaf(raw[5]))


if __name__=='__main__':
    rng=Random(73841);total=check([],[])
    for t in range(7):
        raw=[bytes([p,t]) for p in range(t+2)]
        labels=[{k for k in (1,3,4) if rng.randrange(3)==0} for _ in raw]
        total+=check(raw,labels)
    attacks()
    print(total,'independent rank/window/point cases verified')
