"""Check weighted native searches, complete historical groups and pending pre-birth guards."""

from collections import defaultdict
from random import Random

from check_epoch_owner_timing import Replay, rejects
from epoch_owner_groups import Builder, check_owner, owner_truth, prove_window, read_lookup, read_window
from epoch_owner_timing import authorized_slot, closure, fallback_slot, hashed, ready_cover, slot_for, slots


def pending_before(first,now):
    require_first=first>=1 and now>=first
    if not require_first:
        raise ValueError('invalid original registration/cutoff')
    out=[]
    for j in range(1,now.bit_length()):
        s=1<<j
        e=((first-1)//s)*s
        if e>=s and first<=closure(e,s)<=now:
            out.append((e,s))
    return out


def make_driver(epochs,raw,scope,seed):
    payload=Builder(epochs,seed)
    replay=Replay(scope,lambda e,s,i:payload.at(e,s).maps[i].root,raw,lambda e,s:payload.at(e,s).salt)
    return payload,replay


def at_key(payload,e,s,q):
    cat=payload.at(e,s)
    i=slot_for(cat.salt,q,s)
    return cat.maps[i]


def check():
    rng=Random(109828)
    keys=[hashed(b'key',i) for i in range(68)]
    epochs=[]
    owners=defaultdict(dict)
    pos=0
    first=33
    protected=keys[-1]
    for t in range(1,289):
        rows=defaultdict(list)
        for i in range(500 if t==21 else t%7):
            q=rng.choice(keys[:-1])
            rows[q].append((pos,hashed(b'body',pos)))
            pos+=1
        if t in (first,56,117):
            rows[protected].append((pos,hashed(b'known',t)))
            pos+=1
        epochs.append(dict(rows))
        for q,items in rows.items():
            owners[q][t]=items
    raw=lambda t:(t,hashed(b'raw',t))
    scope=hashed(b'timing-scope',0)
    payload,clock=make_driver(epochs,raw,scope,hashed(b'private-test-seed',0))
    probes=groups=0
    for t in range(1,len(epochs)+1):
        clock.advance(t)
        for e,s in ready_cover(t):
            q=keys[t%len(keys)]
            group,pf=at_key(payload,e,s,q).lookup(q)
            pin=fallback_slot(clock.tips[t],e,s,q,clock.fallback(t,e,s,q))
            assert pin==authorized_slot(clock.tips[t],clock.tips,e,s,q,clock.packets(e,s,q))
            f=read_lookup(pin,q,pf)
            original=owner_truth(owners[q],e,s)
            assert f==(original.ref if original else None)
            if group:
                gs=min(len(epochs[k-1]) for k in owners[q] if e-s<k<=e)
                check_owner(pin,q,pf,original,s,gs)
                lo,hi=t//2,3*t
                packet=prove_window(group,lo,hi)
                expected=[row for k,raws in sorted(owners[q].items()) if e-s<k<=e for row in raws if lo<=row[0]<hi]
                assert read_window(f,lo,hi,packet)==expected
                groups+=1
            probes+=1

    # The 32-epoch catalogue ending at 32 is announced before registration at
    # 33, but becomes eligible at 64. It does not contain the true first entry.
    assert (32,32) not in ready_cover(first-1) and (32,32) in pending_before(first,64)
    changed=[dict(row) for row in epochs]
    changed[1][protected]=[(0,hashed(b'forged',2))]
    # A malicious publisher may present false content in just that one frozen
    # local map; structural auditing never purports to validate owner data.
    alternative=Builder(changed,hashed(b'private-test-seed',0))
    def bucket(e,s,i):
        b=alternative if (e,s)==(32,32) else payload
        return b.at(e,s).maps[i].root
    malicious=Replay(scope,bucket,raw,lambda e,s:payload.at(e,s).salt)
    for t in range(1,65):
        malicious.advance(t)
    for e,s in ready_cover(first-1):
        root=fallback_slot(malicious.tips[first-1],e,s,protected,malicious.fallback(first-1,e,s,protected))
        assert read_lookup(root,protected,at_key(payload,e,s,protected).lookup(protected)[1]) is None
    # The genuine postregistration positive still verifies.
    e,s=next(c for c in ready_cover(64) if c[0]-c[1]<first<=c[0])
    root=fallback_slot(malicious.tips[64],e,s,protected,malicious.fallback(64,e,s,protected))
    check_owner(root,protected,at_key(payload,e,s,protected).lookup(protected)[1],owner_truth(owners[protected],e,s),s,len(epochs[first-1]))
    root=fallback_slot(malicious.tips[64],32,32,protected,malicious.fallback(64,32,32,protected))
    assert read_lookup(root,protected,at_key(alternative,32,32,protected).lookup(protected)[1]) is not None
    rejects(lambda: read_lookup(root,protected,at_key(payload,32,32,protected).lookup(protected)[1]))
    return dict(epochs=len(epochs),raw_occurrences=pos,old_native_lookups=probes,distinct_checked_positive=groups,
                protected_delayed_catalogues=len(pending_before(first,64)),largest_slot_array=max(slots(s) for _,s in payload.by_interval))


if __name__=='__main__':
    print(check())
