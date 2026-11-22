"""Open a count-bound Merkle path without computing the rest of the server's layout."""

from bisect import bisect_left
from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require


class SplitReader:
    def __init__(self,n,data):
        self.count=n
        self.reader=Reader(data)

    def split(self,i,j):
        size=natural(self.reader)
        require(0<size<j-i,'invalid explicit child count')
        return i+size


def encode(n,layout,indices):
    result=bytearray()
    ids=tuple(indices)
    def visit(a,b,lo,hi):
        if lo==hi or b==a+1:return
        m=layout.split(a,b)
        result.extend(varint(m-a))
        p=bisect_left(ids,m,lo,hi)
        visit(a,m,lo,p);visit(m,b,p,hi)
    visit(0,n,0,len(ids))
    return bytes(result)


def attach(index,packet):
    require(packet[0]==b'AVquery2','explicit counts require native compact anchors')
    n=len(index.objects)
    ids=[];i=0
    for row in packet[1]:
        i+=row[0];ids.append(i)
    answer=packet.copy()
    answer[3]=[b'AVcuts01',encode(n,index.layout,ids),packet[3]]
    return answer


def verify(n,values,splits,path,root):
    from weighted_group_dictionary import branch
    require(type(path) is bytes,'invalid explicit native frontier')
    shape=SplitReader(n,splits);hidden=Reader(path)
    ids=sorted(values)
    require(not ids or 0<=ids[0]<=ids[-1]<n,'unknown historical point')
    todo=[(0,n,0,len(ids))] if ids else []
    result=[]
    while todo:
        node=todo.pop()
        if len(node)==2:
            right=result.pop();left=result.pop()
            a,b=node;result.append(branch(a,left,b,right))
        else:
            i,j,lo,hi=node
            if lo==hi:
                result.append(hidden.take(32))
            elif i+1==j:
                result.append(values[i])
            else:
                m=shape.split(i,j);p=bisect_left(ids,m,lo,hi)
                todo.extend(((m-i,j-m),(m,j,p,hi),(i,m,lo,p)))
    require(not ids or result==[root],'different explicit historical root')
    hidden.done();shape.reader.done()
