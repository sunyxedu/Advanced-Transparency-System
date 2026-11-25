"""Exercise actual-date, untrusted slot hints with empty epochs, bursts, and old compact proofs."""

from collections import Counter, defaultdict
from random import Random

from check_epoch_owner_groups import pending_before
from check_epoch_owner_timing import Replay, rejects
from epoch_owner_fences import Appointments,Compact,FenceAudit,fallback_fence,fence_hash,read_slices,slot_licensed
from epoch_owner_groups import owner_truth,prove_window,read_window
from epoch_owner_timing import appointment,closure,hashed,hold,ready_cover,slots,ticket


def clock_for(archive,scope,raw):
    f=lambda e,s,i:archive.fences[e,s][i]
    return Replay(scope,lambda e,s,i:fence_hash(f(e,s,i)),raw,lambda e,s:hashed(b'FtMode01',scope,e,s),
                  auditor=FenceAudit(scope,f))


def ordinary(clock,t,e,s,q,i,f):
    fb=clock.fallback(t,e,s,q,index=i)
    return fallback_fence(clock.tips[t],e,s,i,q,f,fb),fb


def scheduled(clock,t,e,s,q,i,f,accepted):
    when=appointment(e,s,i)
    prior=clock.tips[when]
    receipt=ticket(prior,clock.rows[when],('atom' if s==1 else 'cell',e,s,i))
    hold(prior,clock.scope,accepted[when])
    return slot_licensed(clock.tips[t],prior,e,s,i,q,f,receipt),receipt


def test():
    rng=Random(818978)
    names=[hashed(b'id',i) for i in range(211)]
    epochs=[]
    gs=defaultdict(dict)
    p=0
    for t in range(1,641):
        frame=defaultdict(list)
        for _ in range(2000 if t in (18,169) else t%9):
            q=rng.choice(names)
            frame[q].append((p,hashed(b'row',p)))
            p+=1
        epochs.append(frame)
        for q,row in frame.items():
            gs[q][t]=row
    arc=Compact(epochs)
    clock=clock_for(arc,hashed(b'source-scope',1),lambda t:(t,hashed(b'raw',t)))
    ops=Counter()
    held={}
    for t in range(1,len(epochs)+1):
        clock.advance(t)
        held[t]=clock.tips[t].digest()
        q=names[t%len(names)]
        for e,s in ready_cover(t):
            i,f,group,proof=arc.lookup(e,s,q)
            top,fb=ordinary(clock,t,e,s,q,i,f)
            top2,tk=scheduled(clock,t,e,s,q,i,f,held)
            assert top==top2
            ref=read_slices(top,q,proof)
            want=owner_truth(gs[q],e,s)
            assert ref==(want.ref if want else None)
            if want:
                pe=min(len(epochs[k-1]) for k in gs[q] if e-s<k<=e)
                cap=(32*s.bit_length()**4*pe).bit_length()+2
                assert read_slices(top,q,proof,max_steps=cap)==ref
                lo,hi=t,t*5
                assert read_window(ref,lo,hi,prove_window(group,lo,hi))==[
                    row for k,items in sorted(gs[q].items()) if e-s<k<=e for row in items if lo<=row[0]<hi]
                ops['present']+=1
            ops['ready_lookups']+=1
    # Use at least two real occupied fences followed by an optional padding slot.
    coord=next((e,s) for (e,s),f in arc.fences.items() if closure(e,s)<=len(epochs) and len([v for v in f if v])>1)
    e,s=coord
    q=arc.fences[coord][1][0]
    i,f,_,_=arc.lookup(e,s,q)
    assert i==1
    wrong=arc.fences[coord][0]
    when=appointment(e,s,0)
    actual=ticket(clock.tips[when],clock.rows[when],('cell',e,s,0))
    rejects(lambda: slot_licensed(clock.tips[len(epochs)],clock.tips[when],e,s,0,q,wrong,actual))
    # A correct reporter cannot silently treat a missing appointment as success.
    when=appointment(e,s,i)
    packet=ticket(clock.tips[when],clock.rows[when],('cell',e,s,i))
    rejects(lambda: slot_licensed(clock.tips[when],clock.tips[when],e,s,i,q,f,packet))
    rejects(lambda: slot_licensed(clock.tips[len(epochs)],clock.tips[when+1],e,s,i,q,f,packet))
    owner=Appointments(clock.scope,q)
    _,_,group,local=arc.lookup(e,s,q)
    original=owner_truth(gs[q],e,s)
    assert group.ref==original.ref
    n=min(len(epochs[k-1]) for k in gs[q] if e-s<k<=e)
    assert owner.reserve(e,e,s,i,original.ref,n)==when
    rejects(lambda: owner.resolve(clock.tips[e+s],held[e+s],e,s))
    rejects(lambda: owner.receive(clock.tips[when+1],held[when+1],e,s,f,packet,local))
    owner.receive(clock.tips[when],held[when],e,s,f,packet,local)
    rejects(lambda: owner.resolve(clock.tips[when],held[when],e,s))
    assert owner.resolve(clock.tips[e+s],held[e+s],e,s)==original.ref and not owner.pending
    test_slot=('cell',e,s,i)
    declared={}
    detached=FenceAudit(clock.scope,lambda v,h,k:declared[v,h,k])
    for t in range(1,when+1):
        real=clock.rows[t]
        for (kind,end,width,index),hv in real:
            if kind in ('cell','atom'):
                declared[end,width,index]=arc.fences[end,width][index]
        if t==when:
            for fake in ((b'',f[1],f[2]),None):
                declared[e,s,i]=fake
                # Even when the untrusted publisher rehashes its false openings,
                # the auditor's already accepted preceding fence prevents them.
                tampered=[(c,fence_hash(fake) if c==test_slot else v) for c,v in real]
                rejects(lambda: detached.accept(t,*clock.raw(t),tampered))
                assert detached.epoch==t-1
            declared[e,s,i]=f
        assert detached.accept(t,*clock.raw(t),real).digest()==held[t]
    return dict(epochs=len(epochs),positions=p,**ops,largest_closed_slot_count=max(slots(s) for _,s in clock.closed),
                distinct_shared_positive_heads=len(arc.incarnations),**clock.counts)


if __name__=='__main__':
    print(test())
