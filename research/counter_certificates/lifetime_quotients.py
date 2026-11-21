"""Prepare noninteractive unspent-token certificates jointly at old, already fixed cutoffs."""

from bisect import bisect_left
from dataclasses import dataclass
from struct import pack

import external_prefix_caps as caps
from packed_digit_runs import require
from signed_run_support import SignedVector, challenge
from vindex_history import uint


def product(values):
    layer = list(values)
    while len(layer) > 1:
        paired = [layer[i]*layer[i+1] for i in range(0,len(layer)-1,2)]
        if len(layer) % 2:
            paired.append(layer[-1])
        layer = paired
    return layer[0] if layer else 1


def all_witnesses(group, factors, selected=None):
    """Accumulate unrequested factors once, and prepare all selected roots with a product tree."""
    ids = sorted(factors) if selected is None else sorted(set(selected))
    chosen = set(ids)
    require(chosen <= factors.keys(), "unknown requested live token")
    base = group.base
    for index, factor in factors.items():
        if index not in chosen:
            base = pow(base, factor, group.modulus)
    levels = [[factors[i] for i in ids]]
    while len(levels[-1]) > 1:
        lower = levels[-1]
        upper = [lower[i] * lower[i + 1] for i in range(0, len(lower) - 1, 2)]
        if len(lower) % 2:
            upper.append(lower[-1])
        levels.append(upper)
    result = {}
    todo = [(len(levels) - 1, 0, base)] if ids else []
    while todo:
        level, index, value = todo.pop()
        if not level:
            result[ids[index]] = group.wire(value)
            continue
        child, lower = 2 * index, levels[level - 1]
        if child + 1 == len(lower):
            todo.append((level - 1, child, value))
        else:
            todo.extend(((level - 1, child, pow(value, lower[child + 1], group.modulus)),
                         (level - 1, child + 1, pow(value, lower[child], group.modulus))))
    return result


@dataclass(frozen=True, slots=True)
class Life:
    born: int
    spent: int | None
    factor: int


@dataclass(frozen=True, slots=True)
class Anchor:
    time: int
    statement: bytes
    made: bytes
    spent: bytes


class Profile:
    def __init__(self, group, context, *, representative_bits=256, challenge_bits=128):
        require(isinstance(group,SignedVector) and type(context) is bytes and
                64 <= representative_bits <= min(512,group.modulus.bit_length()//2-4) and
                64 <= challenge_bits <= 512,"invalid lifetime certificate group")
        self.be,self.bits,self.challenge_bits = group,representative_bits,challenge_bits
        self.context = caps.hashed(b"LT-seal1",group.identity,context,pack(">HH",representative_bits,challenge_bits))

    def representative(self, body):
        require(type(body) is bytes,"expected a canonical row token")
        prime = challenge(caps.frame(b"LT-token",(self.context,body)),self.bits)
        require(prime != 3,"exhausted token hash-to-prime search")
        return prime

    def prime(self, anchor, z):
        return challenge(caps.frame(b"LT-random-prime",(self.context,pack(">Q",anchor.time),anchor.statement,
                                                      anchor.made,anchor.spent,self.be.wire(z))),self.challenge_bits)

    def packet(self, z, u, v, r):
        return caps.encode([self.be.wire(z),self.be.wire(u),self.be.wire(v),
                            r.to_bytes((self.challenge_bits+7)//8,"big")])

    def verify(self, anchor, receipt):
        require(isinstance(anchor,Anchor) and uint(anchor.time) and type(anchor.statement) is bytes,"malformed anchor")
        be = self.be
        made,spent = be.unit(anchor.made),be.unit(anchor.spent)
        data = caps.decode(receipt)
        require(type(data) is list and len(data)==4 and type(data[3]) is bytes and
                len(data[3])==(self.challenge_bits+7)//8,"bad residual certificate")
        z,u,v = map(be.unit,data[:3])
        prime = self.prime(anchor,z)
        r = int.from_bytes(data[3],"big")
        require(r < prime and be.normalize(pow(u,prime,be.modulus)*pow(be.base,r,be.modulus))==z and
                be.normalize(pow(v,prime,be.modulus)*pow(spent,r,be.modulus))==made,
                "unmatched produced and consumed rows")
        return data[0]


def direct(p, anchor, live_factors):
    """Independent materialized-integer reference for a single seal."""
    be = p.be
    exponent = product(live_factors)
    z = pow(be.base,exponent,be.modulus)
    q,r = divmod(exponent,p.prime(anchor,z))
    return p.packet(z,pow(be.base,q,be.modulus),pow(be.unit(anchor.spent),q,be.modulus),r)


def cover(base, first, stop):
    left,right = base+first,base+stop
    while left < right:
        if left % 2:
            yield left
            left += 1
        if right % 2:
            right -= 1
            yield right
        left //= 2
        right //= 2


class Batch:
    """The schedule may use a completed horizon. The verifier needs only its particular receipt and anchor."""
    def __init__(self, p, anchors, lives):
        self.p = p
        self.anchors = tuple(anchors)
        self.times = [a.time for a in self.anchors]
        require(self.times and all(uint(t) for t in self.times) and
                all(x < y for x,y in zip(self.times,self.times[1:])),"unordered issued cutoffs")
        n = len(self.times)
        self.base = 1 << (n-1).bit_length()
        local = [[[],[]] for _ in range(2*self.base)]
        self.attachments = 0
        for life in lives:
            require(uint(life.born) and (life.spent is None or uint(life.spent) and life.born<=life.spent) and
                    type(life.factor) is int and life.factor>1,"invalid lifetime")
            first = bisect_left(self.times,life.born)
            stop = n if life.spent is None else bisect_left(self.times,life.spent)
            for side,lo,hi in ((0,first,stop),(1,stop,n)):
                for node in cover(self.base,lo,hi):
                    local[node][side].append(life.factor)
                    self.attachments += 1
        self.factors = [(product(x),product(y)) for x,y in local]
        self.work = {"root_exponent_bits":0,"response_exponent_bits":0,"root_powers":0,"response_powers":0}
        self.roots = [None]*n
        self.moduli = [1]*(2*self.base)
        self.receipts = [None]*n

    def power(self, value, exp, phase):
        if exp==0:
            return 1
        if exp==1:
            return value
        self.work[phase+"_exponent_bits"] += exp.bit_length()
        self.work[phase+"_powers"] += 1
        return pow(value,exp,self.p.be.modulus)

    def root_pass(self,node,lo,hi,z,y):
        if lo>=len(self.times):
            return
        a,b = self.factors[node]
        z,y = self.power(z,a,"root"),self.power(y,b,"root")
        if hi == lo+1:
            anchor = self.anchors[lo]
            require(self.p.be.wire(y)==anchor.spent,"lifetime spends differ from source")
            self.roots[lo] = self.p.be.normalize(z)
            self.moduli[node] = self.p.prime(anchor,z)
            return
        mid = (lo+hi)//2
        self.root_pass(2*node,lo,mid,z,y)
        self.root_pass(2*node+1,mid,hi,z,y)
        self.moduli[node] = self.moduli[2*node]*self.moduli[2*node+1]

    def answer_pass(self,node,lo,hi,parent_mod,r,u,v,y):
        if lo>=len(self.times):
            return
        p,be=self.p,self.p.be
        modulus = self.moduli[node]
        step = parent_mod//modulus
        carry,r = divmod(r,modulus)
        u = self.power(u,step,"response")*self.power(be.base,carry,"response") % be.modulus
        v = self.power(v,step,"response")*self.power(y,carry,"response") % be.modulus
        a,b = self.factors[node]
        y,v = self.power(y,b,"response"),self.power(v,b,"response")
        carry,r = divmod(r*a,modulus)
        u = self.power(u,a,"response")*self.power(be.base,carry,"response") % be.modulus
        v = self.power(v,a,"response")*self.power(y,carry,"response") % be.modulus
        if hi==lo+1:
            self.receipts[lo] = p.packet(self.roots[lo],u,v,r)
            return
        mid = (lo+hi)//2
        self.answer_pass(2*node,lo,mid,modulus,r,u,v,y)
        self.answer_pass(2*node+1,mid,hi,modulus,r,u,v,y)

    def prepare(self):
        require(self.receipts[0] is None,"lifetime batch already prepared")
        self.root_pass(1,0,self.base,self.p.be.base,self.p.be.base)
        self.answer_pass(1,0,self.base,self.moduli[1],1,1,1,self.p.be.base)
        return self.receipts
