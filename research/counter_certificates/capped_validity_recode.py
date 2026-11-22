"""Derive the chronological capped root from maximal identical subtrees of a single authentic original Age root."""

from dataclasses import dataclass
from functools import lru_cache

from age_biased_catalogue import geometry
from capped_age_catalogue import capped_geometry
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True)
class Plan:
    original:dict
    capped:dict
    blocks:tuple


@lru_cache(maxsize=8)
def plan(n):
    """Intern ordered binary shapes independently of their digests. Only a matching interval AND full shape are reusable."""
    require(uint(n),'invalid native object count')
    symbols={}
    def shapes(layout):
        ids={};splits={}
        def scan(i,j):
            code=0
            if i+1<j:
                m=layout.split(i,j);splits[i,j]=m
                children=scan(i,m),scan(m,j)
                code=symbols.setdefault(children,1+len(symbols))
            ids[i,j]=code
            return code
        if n:scan(0,n)
        return ids,splits
    a,original=shapes(geometry(n))
    b,capped=shapes(capped_geometry(n))
    blocks=[]
    def collect(i,j):
        if a[i,j]==b.get((i,j)):
            blocks.append((i,j))
        else:
            m=original[i,j];collect(i,m);collect(m,j)
    if n:collect(0,n)
    return Plan(original,capped,tuple(blocks))


def make(n,source_node):
    blocks=plan(n).blocks
    if len(blocks)<2:return b''
    values=[source_node(i,j) for i,j in blocks]
    require(all(map(digest,values)),'missing original common subtree')
    return b''.join(values)


def read(n,original,proof):
    require(uint(n) and digest(original) and type(proof) is bytes,'invalid original chronological source')
    layout=plan(n);k=len(layout.blocks)
    if k<2:
        require(not proof and (n or original==TreeHash.empty),'invalid identical or empty geometry')
        return original
    require(len(proof)==32*k,'incomplete or trailing common-fragment evidence')
    nodes={span:proof[32*i:32*(i+1)] for i,span in enumerate(layout.blocks)}
    def root(splits,i,j):
        if (i,j) in nodes:return nodes[i,j]
        m=splits[i,j]
        return branch(m-i,root(splits,i,m),j-m,root(splits,m,j))
    require(root(layout.original,0,n)==original,'common subtrees disagree with original native Age root')
    return root(layout.capped,0,n)
