"""Finite adversarial and independent lifetime checks for both original MMB register machines."""

import json
from random import Random

from external_prefix_caps import decode,encode
from mmb_client_native import Native
from mmb_client_stacks import Server,advance,attach,codes,fields,packet,unpack_codes,vector
from mmb_client_terms import CausalSource,Profile,Source
from mmb_clock_tickets import Coloring,changes,live,pop_order,push_order
from packed_digit_runs import require


def reject(test):
    try:test()
    except (ValueError,KeyError,IndexError,TypeError):return
    raise ValueError('malicious or unrelated historical state was accepted')


def exercise(mode,limit=512):
    rng=Random(250)
    a=[rng.randbytes(32) for _ in range(limit)]
    b=list(a);b[0]=bytes(v^1 for v in b[0])
    x,y=(Source(vals,Profile(mode)) for vals in (a,b))
    native=Native(x)
    model=Coloring(limit,phases=True)
    size=model.lanes
    ra,rb=Server(x,model,sealed=True),Server(y,model,sealed=True)
    count=poison=0
    for m in [3,5,9,17,33,62,115,125,191,250,301,383,445,479]:
        w=ra.attach(m);wb=rb.attach(m)
        old=attach(Profile(mode),m,x.root(m),w,size,0,sealed=True)
        reject(lambda:attach(Profile(mode),m,x.root(m),wb,size,0,sealed=True))
        tag,select,literal=decode(w)
        require(literal,'missing genuine old attachment')
        reject(lambda:attach(Profile(mode),m,x.root(m),encode([tag,select,literal[:-1]+bytes([literal[-1]^1])]),size,0,sealed=True))
        for k in [1,2,7,17,30]:
            n=m+k
            if n>=limit:continue
            ra.attach(m);rb.attach(m)
            wa,wrong=ra.advance(n),rb.advance(n)
            p=Profile(mode)
            updated,_=advance(p,old,n,x.root(n),wa)
            require(updated.trusted==vector(ra.tops(),size),'honest private state mismatch')
            reject(lambda:advance(p,old,n,y.root(n),wrong))
            reject(lambda:advance(p,old,n,x.root(n),packet(*fields(wa)[:4],b''),atoms=b[m:n-1]))
            labels,vals,rear,vec,fresh=fields(wa)
            removed,added=changes(m,n);nr,na=len(removed),len(added)
            selected=unpack_codes(labels,nr+na,size)
            if na:
                # The sender gets to choose a different honest lane for a fresh value.
                # This is allowed. The receiver alone computes the value and hence the new binding.
                selected[-1]=(selected[-1]+1)%size
                other_packet=packet(codes(selected,size),vals,rear,vec,fresh)
                try:
                    alternative,_=advance(p,old,n,x.root(n),other_packet)
                except ValueError:
                    # Positions in the old authenticated lane-vector proof don't fit the changed choice.
                    pass
                else:
                    require(alternative.pin==x.root(n),'a lane label altered the native commitment')
                    reject(lambda:advance(p,old,n,y.root(n),other_packet))
                    poison+=1
            if fresh:
                delta=bytes([fresh[0]^1])+fresh[1:]
                reject(lambda:advance(p,old,n,x.root(n),packet(labels,vals,rear,vec,delta)))
            if vals:
                mutated=list(vals);v=mutated[0];mutated[0]=v[:-1]+bytes([v[-1]^1])
                reject(lambda:advance(p,old,n,x.root(n),packet(labels,mutated,rear,vec,fresh)))
            if vec:
                reject(lambda:advance(p,old,n,x.root(n),packet(labels,vals,rear,vec+b'z',fresh)))
            count+=1
    # Deliberate *total* redistribution at bootstrap: all old values were checked against the
    # original root, even if the lane choices now spoil the order of some future accesses.
    m=111
    tag,_,literals=decode(ra.attach(m))
    changed=encode([tag,codes([0]*len(live(m)),size),literals])
    cheated=attach(Profile(mode),m,x.root(m),changed,size,0,sealed=True)
    rb.attach(m);wrong=rb.advance(m+1)
    reject(lambda:advance(Profile(mode),cheated,m+1,y.root(m+1),wrong))
    # An independent single native root never registers a future summary by itself.
    return dict(swapped_histories_and_bad_fresh_paths=count,accepted_alternate_explicit_color_choices=poison)


def public_clock():
    totals={}
    for n in (63,250,1025,4094):
        first=Coloring(n,phases=True)
        second=Coloring(n+17,phases=True)
        require(all(second.lane(x)==first.lane(x) for x in first.colors if x[0]<=n),
                'public online-phase choices depend on the future horizon')
        rng=Random(n)
        for _ in range(130):
            m=rng.randrange(n);t=rng.randrange(m+1,n+1)
            old,new=changes(m,t)
            require(old==live(m)-live(t) and new==live(t)-live(m),'skipped an outstanding register')
        totals[n]=first.lanes
    return totals


if __name__=='__main__':
    print(json.dumps(dict(public_clock=public_clock(),forward=exercise('forward'),double=exercise('double')),indent=2))
