"""Prunable low-end directory cuts of currently exposed unary-path representatives."""

from backward_radix_transition import Node
from batch_spine_hashes import COL, column_split, require


def build(values,combine):
    def run(start,n,tail):
        if n==1:return Node(values[start])
        k,next_tail=column_split(start,n,tail)
        l=run(start,k,False);r=run(start+k,n-k,next_tail)
        return Node(combine(COL,l.value,r.value),l,r)
    return run(0,len(values),True)


def clip(root,size,limit):
    def visit(node,start,n,tail):
        if start>=limit:
            node.left=node.right=None
        elif start+n>limit and node.left is not None:
            k,next_tail=column_split(start,n,tail)
            visit(node.left,start,k,False);visit(node.right,start+k,n-k,next_tail)
    visit(root,0,size,True)


def open_cut(root,size,known):
    ids=iter(sorted(known))
    next_id=next(ids)
    proof=[]
    def visit(node,start,n,tail):
        nonlocal next_id
        require(node is not None,"selected historical column was evicted")
        if next_id is None or next_id>=start+n:
            proof.append(node.value)
        elif n==1:
            require(start==next_id and node.value==known[start],"different live masked column")
            next_id=next(ids,None)
        else:
            k,next_tail=column_split(start,n,tail)
            visit(node.left,start,k,False);visit(node.right,start+k,n-k,next_tail)
    visit(root,0,size,True)
    require(next_id is None,"unavailable requested column")
    return proof
