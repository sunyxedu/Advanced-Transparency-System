"""Direct page-epoch statements and wire format shared by the prover and the independent verifier."""

from struct import pack

import external_prefix_caps as caps
import hash_epoch_tables as tab
from historical_point_vector import Pin, Suite
from monotone_graph import Reader
from packed_digit_runs import require
from vindex_history import digest


BASE, MICRO, MERGE, CAP = range(4)


def parameters(suite, level, page, start):
    tab.scope(suite,level,page,start)
    return suite.context+pack('>BIQQ',level,suite.radix,page,start)


def claim(kind, params, *descs, child=None):
    return b'MEclaim1' + bytes([kind]) + params + (child or b'') + b''.join(v.wire() for v in descs)


def base_job(s, level, page, start, cells):
    domain = tab.scope(s,level,page,start)
    state = tab.base(s,level,domain,start,cells)
    params = parameters(s,level,page,start)
    body = b'MEjob001'+bytes([BASE])+params+b''.join(c.encoding() for c in cells)
    return state, (body,claim(BASE,params,state.desc))


def micro_job(s, level, page, a, start, root, updates):
    domain, params = tab.scope(s,level,page,a),parameters(s,level,page,a)
    state = tab.micro(s,level,domain,start,root,updates)
    pieces = [b'MEjob001',bytes([MICRO]),params,pack('>QI',start,len(updates)),root]
    for digit, old, new, path in updates:
        pieces.extend((pack('>I',digit),old.encoding(),new.encoding(),*path))
    return state, (b''.join(pieces),claim(MICRO,params,state.desc))


def merge_job(s, level, page, prior, delta):
    domain = tab.scope(s,level,page,prior.desc.start)
    state = tab.merge(domain,s.radix,prior,delta)
    params = parameters(s,level,page,prior.desc.start)
    body = b''.join((b'MEjob001',bytes([MERGE]),params,prior.desc.wire(),delta.desc.wire(),
                     *prior.columns.rows,*prior.rows.rows,*delta.columns.rows,*delta.rows.rows))
    return state, (body,claim(MERGE,params,prior.desc,delta.desc,state.desc))


def cap_job(params, direct_image, base, steps):
    require(steps and digest(direct_image), 'missing archived native hash micro')
    body = [b'MEjob001',bytes([CAP]),params,direct_image,base.wire(),pack('>I',len(steps))]
    for sparse, combined in steps: body.extend((sparse.wire(),combined.wire()))
    return b''.join(body),claim(CAP,params,steps[-1][1],child=direct_image)


def _pin(r):
    return Pin(r.number(8),r.take(32))


def execute(wire, accept):
    r = Reader(wire)
    require(r.take(8) == b'MEjob001', 'wrong epoch statement')
    kind = r.number(1)
    context, level, radix, page, a = r.take(32),r.number(1),r.number(4),r.number(8),r.number(8)
    require(0 < level <= 63 and 2 <= radix and radix.bit_count() == 1 and a % radix == 0, 'invalid epoch profile')
    # Only the pure hash label and binary join depend on these fields. No genesis or RSA parameters are needed.
    s = HashKernel(context,radix,level)
    domain, params = tab.scope(s,level,page,a),parameters(s,level,page,a)
    if kind == BASE:
        require(radix*40 == len(wire)-r.at, 'invalid initial slot count')
        result = claim(kind,params,tab.base(s,level,domain,a,[_pin(r) for _ in range(radix)]).desc)
    elif kind == MICRO:
        start,n,root = r.number(8),r.number(4),r.take(32)
        require(a <= start < start+n <= a+radix and n*(84+32*s.shift) == len(wire)-r.at, 'invalid micro slice')
        rows = [(r.number(4),_pin(r),_pin(r),[r.take(32) for _ in range(s.shift)]) for _ in range(n)]
        result = claim(kind,params,tab.micro(s,level,domain,start,root,rows).desc)
    elif kind == MERGE:
        prior,delta = tab.Descriptor.parse(r.take(144)),tab.Descriptor.parse(r.take(144))
        require(a == prior.start <= prior.stop == delta.start < delta.stop <= a+radix,'incorrect old merge bounds')
        old_n, new_n = prior.stop-a,delta.stop-delta.start
        def contents(d, n, count, width, record_kind):
            require(40*n+width*count <= len(wire)-r.at,'incomplete merge input tables')
            c = tab.Contents(domain,d.start,d.stop,d.before,d.after,[r.take(40) for _ in range(n)],
                             [r.take(width) for _ in range(count)],record_kind)
            require(c.desc == d,'unbound ordered merge data')
            return c
        old = contents(prior,old_n,radix+old_n,60,b'D')
        sparse = contents(delta,new_n,new_n,52,b'U')
        result = claim(kind,params,prior,delta,tab.merge(domain,radix,old,sparse).desc)
    else:
        require(kind == CAP, 'unknown archive relation')
        direct = r.take(32)
        old = tab.Descriptor.parse(r.take(144))
        require(old.start == a == old.stop and old.before == old.after, 'cap lacks a base table')
        accept(direct,claim(BASE,params,old))
        n = r.number(4)
        require(0 < n <= radix and 288*n == len(wire)-r.at, 'incorrect cap shape')
        for _ in range(n):
            delta,new = tab.Descriptor.parse(r.take(144)),tab.Descriptor.parse(r.take(144))
            require(old.stop == delta.start < delta.stop == new.stop <= a+radix and old.after == delta.before
                    and new.start == a and new.before == old.before and new.after == delta.after, 'bad prefix cap link')
            accept(direct,claim(MICRO,params,delta)); accept(direct,claim(MERGE,params,old,delta,new))
            old = new
        result = claim(CAP,params,old,child=direct)
    r.done()
    return result


class HashKernel:
    label, join, local_root = Suite.label, Suite.join, Suite.local_root
    group = None

    def __init__(self, context, radix, level):
        self.context,self.radix,self.depth,self.shift = context,radix,level,radix.bit_length()-1


class Replay:
    """Full-disclosure correctness control. A replay receipt is priced at its actual length."""
    image = tab.h(b'MEreplay1')

    def prove(self, wire, expected, children=()):
        receipt = caps.encode([wire,list(children)])
        self.verify(expected,receipt)
        return receipt

    def verify(self, expected, receipt):
        def step(want, blob, cap_allowed):
            parts = caps.decode(blob)
            require(type(parts) is list and len(parts) == 2 and type(parts[0]) is bytes and type(parts[1]) is list,
                    'malformed replay receipt')
            kids = iter(parts[1]); sentinel = object()
            def check(image, state):
                require(cap_allowed and image == self.image, 'unapproved replay child')
                child = next(kids,sentinel)
                require(child is not sentinel, 'missing child receipt')
                step(state,child,False)
            require(execute(parts[0],check) == want and next(kids,sentinel) is sentinel, 'wrong replay statement')
        step(expected,receipt,True)
