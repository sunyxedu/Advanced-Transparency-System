"""Authenticate the exact positions of an original NPJOIN group using only ambiguous forks."""

from dataclasses import dataclass

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import split_size


def forced(a,b,n):
    return n<=2 or n==b-a+1


class Runs:
    def __init__(self):
        self.values=[]

    def append(self,a,b):
        require(0<=a<=b and (not self.values or self.values[-1][1]<a),'overlapping original positions')
        if self.values and self.values[-1][1]+1==a:
            self.values[-1]=(self.values[-1][0],b)
        else:
            self.values.append((a,b))


@dataclass(slots=True)
class Work:
    forks:int=0
    cuts:int=0
    coordinates:int=0


def reveal(node):
    """The caller already knows a truthful original whole-group descriptor."""
    out=bytearray()
    def go(node,root):
        ref=node.ref
        if forced(ref.first,ref.last,ref.count):
            if not root:
                out.extend(ref.root)
            return
        left,right=node.children
        l,r=left.ref,right.ref
        m=split_size(ref.count)
        require(l.count==m and r.count==ref.count-m and l.last<r.first and
                (l.first,r.last)==(ref.first,ref.last),'noncanonical source occurrence group')
        if l.count>1: out.extend(varint(l.last-(l.first+l.count-1)))
        if r.count>1: out.extend(varint((r.last-r.count+1)-r.first))
        go(left,False)
        go(right,False)
    go(node,True)
    return bytes(out)


def open_group(ref,reader,work=None):
    """Return disjoint inclusive raw-ordinal runs. Native scalar openings authenticate the geometry only."""
    if work is None: work=Work()
    ref.encode()
    runs=Runs()
    def visit(a,b,n,top):
        require(0<=a<=b and 1<=n<=b-a+1 and (n==1)==(a==b),'invalid original positional group')
        if forced(a,b,n):
            if n<=2 and n<b-a+1:
                runs.append(a,a)
                runs.append(b,b)
            else:
                runs.append(a,b)
            if top:return ref
            work.cuts+=1
            return hist.Ref(a,b,n,reader.take(32))
        work.forks+=1
        m=split_size(n)
        k=n-m
        l=a+m-1+(natural(reader) if m>1 else 0)
        r=b-k+1-(natural(reader) if k>1 else 0)
        require(l<r,'unordered original position split')
        work.coordinates+=int(m>1)+int(k>1)
        return hist.join(visit(a,l,m,False),visit(r,b,k,False))
    require(visit(ref.first,ref.last,ref.count,True)==ref,'different native positional group root')
    return tuple(runs.values)


def decode(ref,packet,work=None):
    r=Reader(packet)
    result=open_group(ref,r,work)
    r.done()
    return result
