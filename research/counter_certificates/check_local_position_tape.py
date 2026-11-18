"""Check all live covers, detached direct/shortened openings, and dated shortcut budgets."""

from hashlib import sha256
from math import ceil

from check_vindex_history import rejected
from local_position_tape import Archive, append, ascend, live, promotion, verify


def check_tape():
    store,values = Archive(),[]
    direct = shortened = 0
    for t in range(1,515):
        v = sha256(t.to_bytes(8,"big")).digest()
        values.append(v)
        previous = store.state
        cut = store.append(v)
        assert append(previous,v,cut)==store.state
        cover=[]
        for h in range(t.bit_length()):
            blocks=[i for i in range(t>>h) if live(t,h,i)]
            assert len(blocks)<=2
            cover.extend((i<<h,(i+1)<<h) for i in blocks)
        cover.sort()
        assert cover[0][0]==0 and cover[-1][1]==t and all(x[1]==y[0] for x,y in zip(cover,cover[1:]))
        if t<40 or t%11==0 or t in (127,128,129,255,256,257,512,513):
            for i in range(t):
                p,_=store.open(i)
                verify(store.state,i,values[i],p)
                direct+=1
                p,link=store.open(i,2)
                if link:
                    claim,upper=link
                    assert ascend(claim.bottom,claim.block,upper)==claim.top
                    def verified(statement):
                        assert statement==claim.encode()
                    verify(store.state,i,values[i],p,verify_jump=verified)
                    rejected(verify,store.state,i,values[i],p)
                    shortened+=1
            p,_=store.open(t-1)
            rejected(verify,store.state,t-1,bytes(32),p)
    return direct,shortened


def deadlines(n,lower,alpha):
    # Deliberately charge both path construction and a single-log or higher prover.
    jobs = {}
    complete = set()
    maximum = stored = 0
    for t in range(1,n+1):
        spent=0
        for h,(ready,remaining,quota) in list(jobs.items()):
            used=min(quota,remaining)
            remaining-=used
            spent+=used
            if remaining==0:
                complete.add((h,ready))
                del jobs[h]
            else:
                jobs[h]=(ready,remaining,quota)
        merge=promotion(t)
        if merge and merge[0]>lower:
            assert (merge[0],t) in complete
        maximum=max(maximum,spent)
        for h in range(lower+1,t.bit_length()):
            s=1<<h
            if t%s:
                continue
            links=s>>lower
            work=links*(h-lower+1)*(1+(h-lower+1).bit_length())**alpha
            delay=s//2-1
            assert h not in jobs and delay>0
            jobs[h]=(t+delay,work,ceil(work/delay))
            stored+=links
    return maximum,stored


if __name__=="__main__":
    print("direct and shortcut equations",check_tape())
    for exponent in (1,2):
        print("model peak work and generated jumps",exponent,deadlines(1<<14,4,exponent))
