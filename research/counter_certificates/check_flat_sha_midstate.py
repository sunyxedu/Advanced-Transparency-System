"""Exercise byte-level SHA cache continuation, padding changes and ordinary full-hash suffix proofs."""

from hashlib import sha256
import json
from pathlib import Path
from random import Random

from flat_sha_midstate import (FlatSlots,Live,PrefixPool,blocks,common_blocks,padded,rolled,rolled_open,
                               structural_cost,verify_rolled,verify_rolled_header)
import raw_sha_opening as engine


def main():
    if not engine.LIB.exists():
        engine.build()
    rnd=Random(9352)
    checks=0
    for prefix in range(128):
        for m in (1,2,3,4,7,16):
            h=rnd.randbytes(prefix)
            children=[rnd.randbytes(32) for _ in range(m)]
            cache=Live()
            slots=FlatSlots(h,dict(enumerate(children)))
            root,work=cache.update(h+b"".join(children))
            assert work==blocks(prefix+32*m)==slots.initial_blocks and slots.root==root
            for j in range(m):
                # Force the first changed byte at the actual child boundary, including at exact block ends.
                children[j]=bytes([children[j][0]^255])+rnd.randbytes(31)
                for k in range(j+2,m,3):
                    children[k]=rnd.randbytes(32)
                new=h+b"".join(children)
                root,work=cache.update(new)
                assert root==sha256(new).digest() and work==structural_cost(prefix,m,j)
                assert slots.patch({i:children[i] for i in [j,*range(j+2,m,3)]})==work and slots.root==root
                checks+=1
            odd=b"other"+h
            swapped=list(reversed(range(m)))+[m]
            child=rnd.randbytes(32)
            new=odd+b"".join([*reversed(children),child])
            cost=slots.patch({m:child},header=odd,order=swapped)
            assert slots.root==sha256(new).digest() and cost==cache.update(new)[1]
            assert slots.patch({m:child})==0
    bodies=[rnd.randbytes(k) for k in (*range(257),700,701,2048)]
    live=Live()
    pools=[PrefixPool(k) for k in (None,0,3,33)]
    for _ in range(300):
        msg=rnd.choice(bodies)
        if rnd.randrange(3)==0 and live.previous:
            # Legal messages can end up containing the previous SHA padding in their raw data.
            msg=(live.previous+rnd.randbytes(rnd.randrange(68)))[:4096]
        cuts=list(range(1,blocks(len(msg))))
        keep=rnd.sample(cuts,rnd.randrange(len(cuts)+1))
        old_raw=live.previous
        root,work=live.update(msg,keep)
        assert root==sha256(msg).digest() and set(live.states)=={0,*keep}
        assert 0<=work<=blocks(len(msg))
        for p in pools:
            assert p.digest(msg)==root
        if msg.startswith(old_raw) and old_raw:
            assert common_blocks(old_raw,padded(msg))==len(old_raw)//64
        checks+=1
    neg=0
    for m in range(1,16):
        c=[rnd.randbytes(32) for _ in range(m)];h=rnd.randbytes(13);t=rolled(h,c)
        trailer=([t[-2]] if m>1 else [])+[c[-1]]
        assert verify_rolled_header(h,m,t[-1],trailer)==2
        try:
            verify_rolled_header(h+b"!",m,t[-1],trailer)
        except ValueError:
            neg+=1
        else:
            raise AssertionError("accepted a substituted authenticated occupancy descriptor")
        for _ in range(8):
            idx=sorted(rnd.sample(range(m),rnd.randrange(1,m+1)));known={i:c[i] for i in idx};proof=rolled_open(t,c,iter(idx))
            assert verify_rolled(h,m,t[-1],known,proof)==2*(m-min(idx))
            assert len(proof)==m-min(idx)-len(idx)+int(min(idx)>0)
            changed=known.copy();changed[idx[0]]=bytes([c[idx[0]][0]^1])+c[idx[0]][1:]
            for descriptor,answers,evidence in ((h+b"!",known,proof),(h,changed,proof),(h,known,proof+[bytes(32)])):
                try:
                    verify_rolled(descriptor,m,t[-1],answers,evidence)
                except ValueError:
                    neg+=1
                else:
                    raise AssertionError("accepted incorrect external suffix opening")
            checks+=1
    result=dict(exact_checks=checks,rolled_rejected=neg,native4=[structural_cost(13,4,j) for j in range(4)],
                native3=[structural_cost(13,3,j) for j in range(3)],pool_blocks=[p.compressions for p in pools])
    folder=Path("tmp/flat-sha-publisher-2026-11-23");folder.mkdir(exist_ok=True,parents=True)
    (folder/"finite.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))


if __name__=="__main__":
    main()
