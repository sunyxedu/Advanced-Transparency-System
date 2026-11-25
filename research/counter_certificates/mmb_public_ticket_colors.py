"""Canonical locally computable public stack coloring, without a horizon table or a secret."""

from mmb_clock_tickets import inward,outward
from packed_digit_runs import require


PRIMES=(2,3,5,7,11,17,31,127,8191)
LANES=sum(p*p for p in PRIMES)


def ticket_id(ticket):
    b,_,_=ticket
    # A real input birth is below 2^63. A geometric neighbor can be
    # inspected in a still-future epoch below 2^64, without accessing data.
    require(0<b<1<<65,'unsupported auxiliary calendar coordinate')
    batch=outward(b)
    require(len(batch)<=32,'too many native writes at a single birth')
    return (b<<5)+batch.index(ticket)


def later_conflicts(t,low):
    a,b,word=t;s=word[2];stride=max(1,s//8)
    found=set()
    for p in range(a+stride,b,stride):
        for z in (*inward(p,low),*outward(p,low)):
            x,y,v=z
            if (v[2]>s or (v[2]==s and z>t)) and (x<a<y<b or a<x<b<y):
                found.add(z)
    return sorted(found)


def coefficients(code,p):
    out=[]
    while code:
        code,d=divmod(code,p);out.append(d)
    return out


def at(digits,x,p):
    value=0
    for a in reversed(digits):value=(value*x+a)%p
    return value


class LocalColor:
    local_routing=True
    lanes=LANES

    def __init__(self,local=0):
        self.local=local

    def lane(self,ticket):
        neighbors=later_conflicts(ticket,self.local)
        require(len(neighbors)<=768,'public conflict-degree bound exceeded')
        here=ticket_id(ticket);ids=[ticket_id(i) for i in neighbors]
        offset=0
        for p in PRIMES:
            me=coefficients(here,p)
            peers=[coefficients(c,p) for c in ids]
            max_degree=max([len(me),*(len(y) for y in peers)])-1
            for x in range(min(p,max_degree*len(peers)+1)):
                y=at(me,x,p)
                if all(at(z,x,p)!=y for z in peers):
                    return offset+x*p+y
            offset+=p*p
        raise ValueError('no public color in the 64-bit polynomial palette')
