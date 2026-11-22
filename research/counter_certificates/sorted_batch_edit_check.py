"""Exact common-fragment optima, genuine split-rule ambiguity and malformed native edit checks."""

from bisect import bisect_left
from hashlib import sha256
import json
from struct import pack

from rank_page_cover import split_size
from snapshot_hash_archive import Archive,occurrence
from sorted_batch_edit import TAG,generate,verify
from sorted_batch_edit_sources import prices
from weighted_group_dictionary import branch


def nrow(key,pos):
    return key,pos,sha256(b"native original edit"+pack(">Q",pos)).digest()


def inventory(snapshot):
    """Build all native intervals independently for small reference trees only."""
    cells={}
    leaves=[]
    def page(i):
        p=snapshot.page(i)
        def visit(at,count):
            start=len(leaves)
            if count==1:
                item=p.slots[at]
                if p.level:
                    ref=page(item)
                else:
                    leaves.append(item)
                    ref=1,occurrence(*item,snapshot.archive.raw_hashes[item[1]])
            else:
                split=split_size(count)
                a,ha=visit(at,split)
                b,hb=visit(at+split,count-split)
                ref=a+b,branch(a,ha,b,hb)
            cells[start,len(leaves)]=ref[1]
            return ref
        return visit(0,len(p.slots))
    if snapshot.head.count:
        assert page(snapshot.head.page)==(snapshot.head.count,snapshot.head.digest)
    return leaves,cells


def exact_terms(before,after,incoming):
    keys,old=inventory(before)
    future,new=inventory(after)
    ranks=[bisect_left(keys,(k,p)) for k,p,_ in incoming]
    guard={i for r in ranks for i in (r-1,r) if 0<=i<len(keys)}
    at={v:i for i,v in enumerate(future)}
    best=[0]+[len(keys)+1]*len(keys)
    for a in range(len(keys)):
        for b in range(a+1,len(keys)+1):
            h=old.get((a,b))
            if h is None or (b>a+1 and any(a<=i<b for i in guard)):
                continue
            first,last=at[keys[a]],at[keys[b-1]]
            if last-first+1==b-a and new.get((first,last+1))==h:
                best[b]=min(best[b],best[a]+1)
    return best[-1],len(guard)


def enumeration():
    checks=terms=0
    for n in range(8):
        routes=[4*i+2 for i in range(n)]
        for order in (routes,routes[::-1],routes[::2]+routes[1::2]):
            for pattern in range(1,1<<(n+1)):
                archive=Archive()
                raw=[nrow(k,i) for i,k in enumerate(order)]
                archive.publish(n+1,raw)
                before=archive.snapshot(1)
                newcomers=[nrow(4*i,n+1+i) for i in range(n+1) if pattern>>i&1]
                # Include some absent positions and multiple new keys in the same old gap.
                if pattern%7==0:
                    newcomers.append(nrow(newcomers[-1][0]+1,newcomers[-1][1]))
                final=archive.publish(2*n+3,newcomers)
                after=archive.snapshot(2)
                w=generate(before,after,newcomers[::-1])
                assert verify(before.head,final.size,newcomers,w)==(final.count,final.digest)
                optimum,guards=exact_terms(before,after,newcomers)
                counts=prices(w,len(newcomers))
                assert (counts['old_terms'],counts['guards'])==(optimum,guards)
                terms+=optimum
                checks+=1
    return dict(exhaustive_original_edit_shapes=checks,independently_minimized_old_fragments=terms)


def ambiguity():
    raw=[nrow(k+2,i) for i,k in enumerate((0,3,4,5,6,1,2))]
    extra=[nrow(0,len(raw))]
    roots=[]
    page_layouts=[]
    pub=[]
    for stop in (5,1):
        a=Archive()
        a.publish(stop,raw[:stop])
        old=a.publish(7,raw[stop:])
        s=a.snapshot(2)
        page_layouts.append([len(s.page(i).slots) for i in s.page(s.head.page).slots])
        new=a.publish(8,extra)
        proof=generate(s,a.snapshot(3),extra)
        roots.append((old.digest,new.digest))
        pub.append((old,proof))
    assert page_layouts==[[4,3],[2,2,3]]
    assert roots[0][0]==roots[1][0] and roots[0][1]!=roots[1][1]
    assert all(verify(pub[0][0],8,extra,p[1])==(8,roots[i][1]) for i,p in enumerate(pub))
    return dict(raw_key_order=[r[0] for r in raw],calendars=[[5,7],[1,7]],native_leaf_pages=page_layouts,
                shared_old_root=roots[0][0].hex(),next_roots=[r[1].hex() for r in roots],
                next_proof_bytes=[len(p[1]) for p in pub])


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("malformed batch edit verified")


def negatives():
    a=Archive()
    first=nrow(1,0)
    fresh=nrow(3,1)
    old=a.publish(1,[first])
    current=a.publish(2,[fresh])
    proof=generate(a.snapshot(1),a.snapshot(2),[fresh])
    prefix=TAG+pack(">I",1)
    original_guard=b"\1"+(1).to_bytes(32,"big")+pack(">Q",0)+first[2]
    assert proof==prefix+original_guard+b"\0\x24"
    assert verify(old,2,[fresh],proof)==(current.count,current.digest)
    hidden=prefix+b"\0"+pack(">Q",1)+occurrence(*first)+b"\0\x24"
    broken=[proof[:-1],proof+b"!",b"x"+proof[1:],TAG+pack(">I",3)+proof[12:],
            prefix+original_guard+b"\1\x24",prefix+original_guard+b"\2\x24",proof[:-1]+b"\xe4",
            proof[:-1]+b"\x34",proof[:-1]+b"\x20",proof[:-1]+b"\x21",hidden,
            prefix+original_guard[:-1]+bytes([original_guard[-1]^1])+b"\0\x24"]
    for w in broken:
        reject(lambda:verify(old,2,[fresh],w))
    invalid=[
        lambda:verify(old,2,[fresh,fresh],proof),
        lambda:verify(old,2,[fresh,(7,1,bytes(32))],proof),
        lambda:verify(old,2,[nrow(3,2)],proof),
        lambda:verify(old,2,[nrow(3,0)],proof),
        lambda:verify(old,1,[fresh],proof),
        lambda:verify(old,2,[],proof),
    ]
    for f in invalid:
        reject(f)
    assert verify(old,2,[],b"")== (old.count,old.digest)
    # Both exact SHA roots below represent the same legitimate sorted tuple set. The old count/root
    # alone cannot force a particular proposed new bracketing.
    third=nrow(5,2)
    next_=a.publish(3,[third])
    full=generate(a.snapshot(2),a.snapshot(3),[third],disclose_all=True)
    # Postfix OLD,OLD,NEW,JOIN,JOIN instead of OLD,OLD,JOIN,NEW,JOIN.
    alternate=full[:-2]+bytes([0x90,2])
    x=verify(current,3,[third],alternate)
    assert x[0]==next_.count and x[1]!=next_.digest
    return dict(rejections=len(broken)+len(invalid),concealed_but_cryptographically_matching_guard_rejected=True,
                valid_alternative_root=x[1].hex())


if __name__=='__main__':
    print(json.dumps(dict(small=enumeration(),ambiguity=ambiguity(),structural=negatives()),sort_keys=True))
