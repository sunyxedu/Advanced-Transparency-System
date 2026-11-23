"""Check native SHA padding transitions and literal/hidden source blocks against independent hashlib."""

from hashlib import sha256
from itertools import combinations
from random import Random

from partial_raw_gap_service import opened,plan,prepare,accept_facts,proof
from raw_sha_opening import prove,states,verify


def main():
    rng=Random(771);checks=0
    for n in (0,1,53,54,55,56,62,63,64,65,118,119,120,126,127,128,129,190,255,256,1025):
        raw=rng.randbytes(n);h=sha256(b'\0'+raw).digest()
        for _ in range(30):
            anchor=states(raw,[i for i in range(1,(n+1)//64+1) if rng.randrange(3)==0])
            need=[i for i in range((n+64)//64) if rng.randrange(4)==0]
            a=prove(raw,need,anchor)
            bytes_,mask,root,_=verify(a,anchor,expected=h)
            assert root==h and all(mask[i] for i in need)
            assert all(v==(raw[i] if mask[(i+1)//64] else 0) for i,v in enumerate(bytes_))
            checks+=1
    rows=[rng.randbytes(n) for n in (0,63,64,127,256,1025)]
    avail=[[(0,1)] if len(row)==63 else [(1,(len(row)+1)//64-1)] if len(row)>=128 else [] for row in rows]
    for b in range(22):
        scheduled=plan(avail,b)
        packets,_,journal,tree,used=prepare(rows,scheduled)
        assert used==min(b,sum(k for v in avail for _,k in v))
        ids=[];facts=[]
        for i,(p,ix) in enumerate(packets):
            partial,mask,h,f=opened(p)
            assert h==sha256(b'\0'+rows[i]).digest() and len(f)==len(ix)
            if i%2:ids.extend(ix);facts.extend(f)
        path=proof(tree,ids);accept_facts(journal,ids,facts,path)
    print(dict(original_sha_openings=checks,certified_cut_schedules=22))


if __name__=='__main__':main()
