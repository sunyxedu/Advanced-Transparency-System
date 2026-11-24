"""Price and verify compressed original blocks and an RFC-authenticated genesis prefix together."""

from dataclasses import dataclass
from struct import pack

import zstandard
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
import shared_window_genesis as genesis
import reader_record_prices as record_prices


@dataclass(slots=True)
class Node:
    start: int
    end: int
    digest: bytes
    left: object
    right: object
    full: int
    required: bool = False
    all_cost: int = 0
    body_cost: int = 0
    hash_cost: int = 0
    all_action: str = ''
    body_action: str = ''
    hash_action: str = ''


def raw_node_prices(v):
    v.all_cost,v.all_action=v.full,'full'
    if v.left:
        v.all_cost,v.all_action=min((v.full,'full'),(1+v.left.all_cost+v.right.all_cost,'fork'))
    if v.required:
        v.body_cost,v.body_action=v.full,'full'
        if v.left:
            v.body_cost,v.body_action=min((v.full,'full'),(1+v.left.body_cost+v.right.body_cost,'fork'))
    else:
        v.body_cost,v.body_action=1,'skip'
    options=[(v.full,'full'),(33+v.body_cost if v.required else 33,'hint' if v.required else 'opaque')]
    if v.left:
        options.append((1+v.left.hash_cost+v.right.hash_cost,'fork'))
    v.hash_cost,v.hash_action=min(options)
    return v


class RawCover:
    def __init__(self, rows, needed, *, record_model=None):
        require(len(rows)>0 and all(type(p) is int and 0<=p<len(rows) for p in needed),'invalid selected positions')
        self.rows=rows
        self.record_model=record_model
        self.compressor=zstandard.ZstdCompressor(level=7)
        self.leaves={}
        self.root=self._build(0,len(rows),needed)

    def _full(self,a,b):
        if self.record_model is not None:
            return self.record_model.encode(a,b)
        body=genesis.record_tape(self.rows[a:b],1)
        compressed=self.compressor.compress(body)
        op,data=(b'Z',compressed) if len(compressed)<len(body) else (b'B',body)
        return op+pack('>I',len(data))+data

    def _build(self,a,b,needed):
        full=self.record_model.cost(a,b) if self.record_model is not None else len(self._full(a,b))
        if b==a+1:
            digest=TreeHash.leaf(self.rows[a])
            v=Node(a,b,digest,None,None,full,a in needed)
            self.leaves[a]=v
        else:
            mid=a+split_size(b-a)
            l,r=self._build(a,mid,needed),self._build(mid,b,needed)
            v=Node(a,b,TreeHash.join(l.digest,r.digest),l,r,full,l.required or r.required)
        return raw_node_prices(v)

    @property
    def size(self):
        return self.root.end

    def _cost(self,v,h,actions=None):
        if v.end<=h:
            return v.all_cost
        if h<=v.start:
            return v.hash_cost
        split=1+self._cost(v.left,h,actions)+self._cost(v.right,h,actions)
        if actions is not None:
            actions[v.start,v.end]='full' if v.full<=split else 'fork'
        return min(v.full,split)

    def cost(self,h):
        require(type(h) is int and 0<=h<=self.size,'invalid replay endpoint')
        return self._cost(self.root,h) if h else self.root.body_cost

    def encode(self,h):
        require(type(h) is int and 0<=h<=self.size,'invalid replay endpoint')
        actions={}
        target=self._cost(self.root,h,actions) if h else self.root.body_cost
        out=bytearray()

        def visit(v,mode):
            if mode=='prefix':
                if v.end<=h:
                    mode='all'
                elif v.start>=h:
                    mode='hash'
            if mode=='prefix':
                action=actions[v.start,v.end]
            else:
                action=getattr(v,mode+'_action')
            if action=='skip':
                out.extend(b'S')
            elif action=='full':
                out.extend(self._full(v.start,v.end))
            elif action=='fork':
                out.extend(b'F')
                visit(v.left,mode)
                visit(v.right,mode)
            else:
                out.extend((b'H' if action=='hint' else b'D')+v.digest)
                if action=='hint':
                    visit(v,'body')
        visit(self.root,'prefix' if h else 'body')
        require(len(out)==target,'serialization disagrees with raw acquisition tariff')
        return bytes(out)


def read_cover(n,h,expected,packet):
    require(type(n) is int and type(h) is int and 0<n<1<<64 and 0<=h<=n,'invalid original replay span')
    r=Reader(packet)
    values={}

    def visit(a,b,mode):
        if mode=='prefix' and a>=h:
            mode='hash'
        op=r.take(1)
        if op==b'S':
            require(mode=='body','unbound original subtree')
            return None
        if op in (b'D',b'H'):
            require(mode=='hash','opaque hash over mandatory raw input')
            digest=r.take(32)
            if op==b'H':
                visit(a,b,'body')
            return digest
        if op==b'F':
            require(b>a+1,'fork at a raw leaf')
            mid=a+split_size(b-a)
            l,rh=visit(a,mid,mode),visit(mid,b,mode)
            return TreeHash.join(l,rh) if mode!='body' else None
        if op==b'I':
            rows=record_prices.decode(r,b-a)
        else:
            require(op in (b'Z',b'B'),'invalid original block opcode')
            data=r.take(r.number(4))
            if op==b'Z':
                data=zstandard.ZstdDecompressor().decompress(data,allow_extra_data=False)
            rows=genesis.records(data,1,b-a)
        values.update((a+j,raw) for j,raw in enumerate(rows))
        if mode=='body':
            return None

        def hashed(i,j):
            if j==i+1:
                return TreeHash.leaf(rows[i])
            mid=i+split_size(j-i)
            return TreeHash.join(hashed(i,mid),hashed(mid,j))
        return hashed(0,len(rows))

    actual=visit(0,n,'prefix' if h else 'body')
    r.done()
    require(not h or actual==expected,'original RFC prefix or right frontier differs from the certified root')
    return values


def best_threshold(cover, deadlines, requirements, prices):
    """Choose replay or immutable native query programs with exact overlap of their proof objects."""
    expiry={}
    candidates={0}
    require(len(deadlines)==len(requirements),'missing historical question')
    for end,objects in zip(deadlines,requirements,strict=True):
        require(type(end) is int and 0<=end<=cover.size,'invalid native proof deadline')
        candidates.add(end)
        for obj in objects:
            require(type(prices[obj]) is int and prices[obj]>=0,'invalid encoded object tariff')
            expiry[obj]=max(expiry.get(obj,0),end)
    drops={}
    remaining=0
    for obj,end in expiry.items():
        remaining+=prices[obj]
        drops[end]=drops.get(end,0)+prices[obj]
    values={}
    for end in sorted(candidates):
        remaining-=drops.get(end,0)
        values[end]=cover.cost(end)+remaining
    return min(values,key=lambda h:(values[h],h)),values
