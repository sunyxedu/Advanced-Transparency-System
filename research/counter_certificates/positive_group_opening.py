"""Direct keyed positive openings, with raw bytes shared across all requested source positions."""

from bisect import bisect_left
from collections import defaultdict
from heapq import heappop,heappush
from itertools import count

import alphabetic_source as source
from checkpoint_buffer import compact_ref
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import split_size
import shared_manifest_source as native


def worst_positions(archive,key_tree,k):
    """Greedily take the largest remaining marginal in the concrete weighted verification tree."""
    def postings(node,key):
        if node.children is None:
            return 1,(key,node.ref.first),()
        children=tuple(postings(n,key) for n in node.children)
        return max(c[0] for c in children)+3,None,children
    keys=[]
    for label in archive.keys:
        p=postings(archive.roots[label],label)
        keys.append((p[0]+2,None,(p,)))
    def make(a,n,node):
        if n==1:
            return keys[a]
        if node is None:
            m=split_size(n)
            older=younger=None
        else:
            older,younger=node.children
            m=older.count
        x,y=make(a,m,older),make(a+m,n-m,younger)
        return max(x[0],y[0])+2,None,(x,y)
    root=make(0,len(keys),key_tree)
    queue,ids=[],count()
    def enqueue(n):
        heappush(queue,(-n[0],next(ids),n))
    enqueue(root)
    chosen=defaultdict(list)
    total=0
    for _ in range(k):
        marginal,_,node=heappop(queue)
        total-=marginal
        while node[2]:
            children=node[2]
            top=max(children,key=lambda item:item[0])
            for child in children:
                if child is not top:
                    enqueue(child)
            node=top
        label,pos=node[1]
        chosen[label].append(pos)
    return {label:sorted(v) for label,v in chosen.items()},total


def prove(archive,requested,records,*,weighted=False,index=None):
    directory=archive.opening(requested,weighted=weighted,layout_index=index)
    data=bytearray()
    for key,points in sorted(requested.items()):
        require(points and points==sorted(set(points)),"unordered positive request")
        todo=[archive.roots[key]]
        while todo:
            node=todo.pop()
            i=bisect_left(points,node.ref.first)
            if i==len(points) or points[i]>node.ref.last:
                data.append(0)
                data.extend(compact_ref(node.ref))
            elif node.children is None:
                data.append(1)
            else:
                data.append(2)
                todo.extend(reversed(node.children))
    positions=sorted({p for v in requested.values() for p in v})
    return [directory,bytes(data),[records[p] for p in positions]]


def read_digest(count,root,requested,opening,program,leaves,*,weighted=False,verify_root=None):
    present,bind=source.directory_read(count,root,requested,opening,weighted=weighted,verify_root=verify_root)
    require(present==requested.keys(),"positive request contains an absent key")
    r=Reader(program)
    refs={}
    for k,points in sorted(requested.items()):
        require(points and points==sorted(set(points)),"unordered positive read")
        j=0
        todo=[True]
        stack=[]
        while todo:
            if not todo.pop():
                b=stack.pop()
                stack[-1]=hist.join(stack[-1],b)
                continue
            tag=r.number(1)
            if tag==0:
                stack.append(native._ref(r))
            elif tag==1:
                require(j<len(points),"extra positive row")
                p=points[j]
                stack.append(hist.atom(p,leaves[p]))
                j+=1
            else:
                require(tag==2,"unknown native posting fork")
                todo.extend((False,True,True))
        require(j==len(points) and len(stack)==1,"incomplete positive source opening")
        refs[k.to_bytes(32,"big")]=[stack[0]]
    r.done()
    bind(refs)


def read(count,root,requested,packet,*,weighted=False,verify_root=None):
    require(type(packet) is list and len(packet)==3 and type(packet[2]) is list,"invalid positive query proof")
    directory,program,values=packet
    positions=sorted({p for v in requested.values() for p in v})
    require(len(values)==len(positions) and all(type(v) is bytes for v in values),"incomplete original payload table")
    leaves={p:TreeHash.leaf(v) for p,v in zip(positions,values,strict=True)}
    read_digest(count,root,requested,directory,program,leaves,weighted=weighted,verify_root=verify_root)
    return dict(zip(positions,values,strict=True))
