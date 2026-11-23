"""Length-prefixed original byte records in transposed laminar field-repair columns."""

from functools import lru_cache

from compact_manifest_projection import natural
from ct_semantic_index import varint
import external_prefix_caps as caps
from laminar_window_repair import Codec,Demand,Plan
from monotone_graph import Reader
from packed_digit_runs import require
from prefix_moment_archive import P

LAYOUTS=('joint','independent','atoms')


def audiences(size):
    require(type(size) is int and size>=8 and size%2==0,'need a two-half source')
    mid=size//2
    return (Demand(0,size,2),Demand(0,size,0,1),Demand(0,mid,1),Demand(mid,size,1))


@lru_cache(None)
def public_map(size,kind):
    require(kind in LAYOUTS,'incorrect field-code layout')
    ds=audiences(size);mid=size//2
    def ordinary(lo,hi,demands):
        p=Plan(hi-lo,demands)
        rows=[]
        for a,b in p.order:
            for j in range(p.installed[a,b]):
                rows.append(tuple(pow(i+1,j,P) for i in range(a,b)))
        return lo,hi,Codec(p,P,rows)
    if kind=='joint':
        p=Plan(size,ds);rows=[]
        for lo,hi in p.order:
            require(p.installed[lo,hi]==1,'unexpected shared rank')
            rows.append(tuple(i+1 if (lo,hi)==(0,size) else 1 for i in range(lo,hi)))
        return ((0,size,Codec(p,P,rows)),)
    if kind=='independent':
        return (ordinary(0,size,ds[:2]),ordinary(0,mid,(Demand(0,mid,1),)),
                ordinary(mid,size,(Demand(0,mid,1),)))
    return tuple(ordinary(lo,hi,(Demand(0,hi-lo,2),Demand(0,hi-lo,0,1),Demand(0,hi-lo,1)))
                 for lo,hi in ((0,mid),(mid,size)))


def config(size,kind):
    return [b'LWmatrix1',size,P,kind,[[d.lo,d.hi,d.erasures,d.errors] for d in audiences(size)]]


def explicit_map(size,kind):
    return [[[a,b],[[v.lo,list(v.coeff)] for v in c.rows]] for a,b,c in public_map(size,kind)]


@lru_cache(maxsize=128)
def ncolumns(max_bytes):
    require(type(max_bytes) is int and 1<=max_bytes<1<<24,'invalid public record frame width')
    # With k<=2^21, (P/2^64)^k >= 1-k/2^32 > 1/2. The next full
    # eight-byte slot has at least eight spare bits; the previous one is
    # too short even when max_bytes is an exact multiple of eight.
    return max_bytes//8+1


def digits(raw,max_bytes):
    frame=varint(len(raw))+raw;d=ncolumns(max_bytes)
    if len(frame)>max_bytes:
        # A corrupt guess can exceed the published maximum. Map it to a legal
        # vector; its entire record still occupies at most one error position.
        return [0]*d
    x=int.from_bytes(frame,'little');v=[]
    for _ in range(d):
        x,y=divmod(x,P);v.append(y)
    require(not x,'field representation overflow')
    return v


def record(v,max_bytes):
    x=0
    for digit in reversed(v):x=x*P+digit
    require(x.bit_length()<=8*max_bytes,'recovered word exceeds published byte frame')
    frame=x.to_bytes(max_bytes,'little');rd=Reader(frame)
    length=natural(rd);raw=rd.take(length)
    require(not any(frame[rd.at:]),'nonzero original frame padding')
    return raw


def encode(records,kind,*,uniform_width=False):
    n=len(records);params=config(n,kind);banks=[]
    for lo,hi,codec in public_map(n,kind):
        region=records[lo:hi]
        m=max(len(varint(len(x)))+len(x) for x in (records if uniform_width else region))
        field=[digits(row,m) for row in region]
        outputs=[bytearray() for _ in codec.rows];w=codec.word_bytes
        for col in zip(*field,strict=True):
            slab=codec.encode(col)
            for k,out in enumerate(outputs):out.extend(slab[k*w:(k+1)*w])
        banks.append([m,[bytes(wire) for wire in outputs]])
    return [params,banks]


def _selected(size,kind,idx):
    demand=audiences(size)[idx]
    for bank,(lo,hi,codec) in enumerate(public_map(size,kind)):
        if kind=='joint':
            ds=demand
            keep=[i for i,r in enumerate(codec.rows) if ds.lo<=r.lo and r.hi<=ds.hi]
            yield bank,ds.lo,ds.hi,codec,ds,keep
        elif kind=='independent':
            if (lo,hi)==demand.interval:
                ds=Demand(0,hi-lo,demand.erasures,demand.errors)
                yield bank,lo,hi,codec,ds,list(range(len(codec.rows)))
        elif demand.lo<=lo and hi<=demand.hi:
            ds=Demand(0,hi-lo,demand.erasures,demand.errors)
            # A one-erasure child can subscribe just to row zero of the
            # stronger two-row atom. Its full range guarantee is checked too.
            local=Plan(hi-lo,[ds])
            k=local.total
            narrow=Codec(local,P,[r.coeff for r in codec.rows[:k]])
            yield bank,lo,hi,narrow,ds,list(range(k))


def slice_for(packet,idx):
    params,banks=packet
    _,n,_,kind,_=params
    out=[[m,[None]*len(rows)] for m,rows in banks]
    for b,_,_,_,_,keep in _selected(n,kind,idx):
        for k in keep:out[b][1][k]=banks[b][1][k]
    return [params,out]


def recover(packet,idx,cache):
    """The entire local input is this receiver's own noisy/erased window."""
    params,banks=packet
    require(type(params) is list and len(params)==5,'bad original correction parameters')
    _,size,_,kind,_=params
    require(params==config(size,kind) and type(idx) is int and 0<=idx<len(audiences(size))
            and len(banks)==len(public_map(size,kind)),'wrong receiver or public matrix')
    demand=audiences(size)[idx]
    require(len(cache)==demand.hi-demand.lo and all(v is None or type(v) is bytes for v in cache),'out-of-window cache')
    full=[]
    for b,lo,hi,codec,local,keep in _selected(size,kind,idx):
        m,parity=banks[b]
        require(len(parity)==len(public_map(size,kind)[b][2].rows),'wrong number of archive lanes')
        fields=ncolumns(m);w=codec.word_bytes
        require(all(type(parity[i]) is bytes and len(parity[i])==fields*w for i in keep),'short subscription')
        known=[None if v is None else digits(v,m) for v in cache[lo-demand.lo:hi-demand.lo]]
        result=[[] for _ in known]
        for j in range(fields):
            received=b''.join(parity[i][j*w:(j+1)*w] for i in keep)
            x=[None if v is None else v[j] for v in known]
            for vector,value in zip(result,codec.decode_local(local,x,received),strict=True):vector.append(value)
        require(lo==demand.lo+len(full),'repaired nonadjacent support')
        full.extend(record(v,m) for v in result)
    require(len(full)==len(cache),'incomplete recovered support')
    return full
