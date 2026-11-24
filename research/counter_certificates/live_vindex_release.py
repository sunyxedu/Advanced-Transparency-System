"""Causal, current-only VIndex v1 writer. Hash each final dirty fork exactly once per publication."""

from bisect import bisect_left
from collections.abc import Mapping
from dataclasses import dataclass
from heapq import merge

from native_cluster_masks import region
from packed_digit_runs import require
from vindex_batch_map import _prefix_unit,_range
from vindex_external_audit import EMPTY,VALUE,bit,mpt_join,mpt_leaf,split,valid_name


@dataclass(frozen=True,slots=True)
class _Node:
    digest:bytes
    representative:bytes
    test:int|None=None
    left:object=None
    right:object=None


class LiveVIndex:
    def __init__(self,*,split_checks=False,group_bits=None):
        self.top=None
        self.root=EMPTY
        self.nodes={}
        self.tickets={}
        self.split_checks=split_checks
        self.split_delta={}
        require(group_bits is None or type(group_bits) is int and 1<=group_bits<=8192,'invalid causal split band')
        self.group_bits=group_bits
        self.group_delta={}
        self.stats=dict(touched=0,new_keys=0,leaf_hashes=0,fork_hashes=0,removed_forks=0)

    def fetch(self,digest):
        node=self.nodes[digest]
        if node.test is None:
            key=node.representative
            return None,key,self.tickets[key]
        return node.test,node.left.digest,node.right.digest

    def publish(self,changes):
        """Return the canonical map root after simultaneous unique name updates; leave no old version table."""
        updates={}
        for key,ticket in (changes.items() if isinstance(changes,Mapping) else changes):
            require(valid_name(key) and type(ticket) is bytes and len(ticket)==VALUE.size and key not in updates,
                    'invalid or duplicate original VIndex update')
            updates[key]=ticket
        # The first three fields are a local position locator, rather than inputs to the map hash.
        keys=sorted(k for k,t in updates.items() if k not in self.tickets or self.tickets[k][-32:]!=t[-32:])
        fresh_leaves=[_Node(mpt_leaf(k,updates[k][-32:]),k) for k in keys]
        born=sum(k not in self.tickets for k in keys)
        discarded=[]
        kept=[]
        if keys and self.top is not None:
            coded=[k+b'\0' for k in keys]
            todo=[(self.top,0,len(keys))]
            while todo:
                node,a,b=todo.pop()
                if a==b:
                    kept.append(node)
                elif node.test is None:
                    if node.representative in updates and self.tickets[node.representative][-32:]!=updates[node.representative][-32:]:
                        discarded.append(node.digest)
                    else:
                        kept.append(node)
                else:
                    mark=node.test
                    lo,hi=_range(node.representative,mark)
                    a=bisect_left(coded,lo,a,b)
                    if hi is not None:
                        b=bisect_left(coded,hi,a,b)
                    if a==b:
                        kept.append(node)
                    else:
                        discarded.append(node.digest)
                        bound=_prefix_unit(node.representative,mark,1,None)[0]
                        mid=bisect_left(coded,bound,a,b)
                        todo.extend(((node.right,mid,b),(node.left,a,mid)))
        forks=[]
        split_delta={}
        group_delta={}
        if keys:
            nodes=[]
            tests=[]
            def reduce():
                right=nodes.pop()
                left=nodes.pop()
                pivot=tests.pop()
                require(not bit(left.representative,pivot) and bit(right.representative,pivot),'invalid native join order')
                m=_Node(mpt_join(pivot,left.digest,right.digest),left.representative,pivot,left,right)
                nodes.append(m)
                forks.append(m)
            previous=None
            for node in merge(kept,fresh_leaves,key=lambda v:v.representative):
                if previous is not None:
                    pivot=split(previous,node.representative)
                    while tests and tests[-1]>pivot:
                        reduce()
                    require(not tests or tests[-1]<pivot,'invalid original Patricia split order')
                    tests.append(pivot)
                nodes.append(node)
                previous=node.representative
            while tests:
                reduce()
            require(len(nodes)==1,'incomplete native VIndex publication')
            if self.split_checks or self.group_bits is not None:
                def toggle(node):
                    if node.test is None:
                        return
                    value=0
                    for child in (node.left,node.right):
                        if child.test is not None:
                            value^=int.from_bytes(child.digest,'little')
                    if value:
                        if self.split_checks:
                            split_delta[node.test]=split_delta.get(node.test,0)^value
                        if self.group_bits is not None:
                            _,p=region(node.test,node.representative,self.group_bits)
                            key=node.test,p
                            group_delta[key]=group_delta.get(key,0)^value
                for h in discarded:
                    toggle(self.nodes[h])
                for node in forks:
                    toggle(node)
            for digest in discarded:
                del self.nodes[digest]
            self.nodes.update((m.digest,m) for m in (*fresh_leaves,*forks))
            self.top=nodes[0]
            self.root=self.top.digest
        self.tickets.update(updates)
        self.split_delta={b:v.to_bytes(32,'little') for b,v in split_delta.items() if v}
        self.group_delta={key:v.to_bytes(32,'little') for key,v in group_delta.items() if v}
        self.stats=dict(touched=len(updates),new_keys=born,leaf_hashes=len(keys),fork_hashes=len(forks),
                        removed_forks=len(discarded)-(len(keys)-born))
        return self.root
