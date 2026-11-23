"""Enroll optional parity evidence on a previously signed raw prefix, then read a later raw selector independently."""

from hashlib import sha256
from functools import lru_cache
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from detached_graph_read import signed_link
import external_prefix_caps as caps
from first_reader_parity import Tariff,bases,raw_bit,selector
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_consistency
from rfc_source_batch import fold,push_aligned


PROFILE=sha256(b'FPmap001|first m records: parity of all original bits|first row following N: low m bits of final ceil(m/8) bytes little endian; left zero extend|emit Z iff parity inner product; all other dates emit nothing').digest()


@lru_cache(maxsize=4)
def geometry(weights,m,locations):
    tariff=Tariff(weights,m,held=locations)
    prices=tuple(tariff.plan(s)[0] for s in range(1<<m))
    limit=sorted(prices)[len(prices)//8]
    return prices,limit,bases(m,weights,prices,limit)


def early(trust,n,rows,sig,notes):
    require(len(rows)==n and all(type(x)is bytes for x in rows),'missing earlier original prefix')
    tree=Directory(TreeHash,True)
    for v in rows:tree.append_leaf(TreeHash.leaf(v))
    cut=tree.at(n);official=signed_link(trust.origin,sig,SimpleNamespace(size=n,raw=cut.root),notes)
    at=0;front=[]
    for bit in reversed(range(n.bit_length())):
        if n>>bit&1:
            w=1<<bit;front.append([at,w,cut.subroot(at,w)]);at+=w
    return tree,front,official


def enroll(trust,n,m,rows,sig,notes,mode,basis):
    require(1<=m<=n,'invalid raw policy extent')
    tree,front,official=early(trust,n,rows,sig,notes);x=sum(raw_bit(v)<<i for i,v in enumerate(rows[:m]))
    _,_,options=geometry(tuple(map(len,rows)),m,tuple((a,w) for a,w,_ in front))
    require(mode in options and tuple(basis)==options[mode],'basis differs from the past-only publicly fixed price rule')
    advice=sum(((k&x).bit_count()%2)<<i for i,k in enumerate(basis))
    return [b'FPsnap01',trust.origin,PROFILE,n,m,tree.at(n).root,front,*official,list(map(len,rows)),mode,list(basis),
            advice.to_bytes((len(basis)+7)//8,'little')]


def anch(state):return sha256(b'FPheld01'+caps.encode(state)).digest()


def next_row(trust,n,front,official,context,notes):
    end,h,signed,bridge,old_to_later,item=context
    require(type(item)is bytes and type(end)is int and n+1<=end,'wrong selector or signed successor')
    later=signed_link(trust.origin,signed,SimpleNamespace(size=end,raw=h),notes)
    verify_consistency(official[0],later[0],official[1],later[1],tuple(old_to_later))
    stack=[(w,h) for _,w,h in front]
    push_aligned(stack,1,TreeHash.leaf(item));qroot=fold(tuple(h for _,h in stack))
    verify_consistency(n+1,end,qroot,h,tuple(bridge))
    return item


def pick(m,basis,q,tariff):
    """The exact single selector price for the already installed basis, without a source-dependent decoding table."""
    code={0:0}
    for i,g in enumerate(basis):
        require(type(g)is int and 0<g<1<<m and g not in code,'invalid parity basis')
        code.update((v^g,c^(1<<i)) for v,c in tuple(code.items()))
    if q in code:return 0,code[q]
    _,need,c=min((tariff.plan(q^v)[0],q^v,c) for v,c in code.items())
    return need,c


def settings(state):
    _,_,_,n,m,_,front,_,_,weights,_,basis,v=state
    require(len(v)==(len(basis)+7)//8 and int.from_bytes(v,'little')<1<<len(basis),'incorrect held advice width')
    known={(a,w):h for a,w,h in front}
    return n,m,basis,int.from_bytes(v,'little'),known,Tariff(weights,m,held=known)


def send(state,selector_body,tree,raw):
    n,m,basis,_,held,tariff=settings(state);q=selector(selector_body,m);need,_=pick(m,basis,q,tariff)
    bodies=[];siblings=bytearray();cut=tree.at(n)
    def raw_at(p):
        v=raw[p];bodies.append(v);return TreeHash.leaf(v)
    def opaque(a,w):
        h=cut.subroot(a,w)
        if (a,w) not in held:siblings.extend(h)
        return h
    actual=tariff.evidence(need,raw_at,opaque,TreeHash.join)
    require(not need or actual==state[5],'honest selective source changed old root')
    return [b'FPread01',bodies,bytes(siblings)]


def read(trust,pin,state,context,response,notes):
    require(anch(state)==pin and state[:3]==[b'FPsnap01',trust.origin,PROFILE],'wrong old source or installed stateful mapper')
    n,m,basis,v,known,tariff=settings(state)
    item=next_row(trust,n,state[6],state[7:9],context,notes);q=selector(item,m)
    need,coef=pick(m,basis,q,tariff)
    tag,raw,siblings=response;require(tag==b'FPread01' and type(raw)is list,'wrong original record query')
    at=0;observed=0;r=Reader(siblings)
    def raw_at(p):
        nonlocal observed,at
        require(at<len(raw) and type(raw[at])is bytes and len(raw[at])==state[9][p],'wrong original record length')
        data=raw[at];at+=1
        if need>>p&1:observed|=raw_bit(data)<<p
        return TreeHash.leaf(data)
    def opaque(a,w):
        h=known.get((a,w));return r.take(32) if h is None else h
    root=tariff.evidence(need,raw_at,opaque,TreeHash.join);r.done()
    require(at==len(raw) and (not need or root==state[5]),'changed original raw input in the stateful query')
    hit=((coef&v).bit_count()+(need&observed).bit_count())%2
    return ((n,item),) if hit else ()


def direct(trust,n,m,early_raw,sig,context,notes):
    _,peaks,official=early(trust,n,early_raw,sig,notes)
    item=next_row(trust,n,peaks,official,context,notes)
    x=sum(raw_bit(v)<<i for i,v in enumerate(early_raw[:m]));hit=(x&selector(item,m)).bit_count()&1
    return ((n,item),) if hit else ()
