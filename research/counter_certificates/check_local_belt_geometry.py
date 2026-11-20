"""Verify every direct position and closed tape shape across the first 128 public lengths."""

from hashlib import sha256
from check_vindex_history import rejected
import local_belt_geometry as geometry
from rfc_typed_belt import Item, Stream, TypedBelt, commitment, joined


if __name__=="__main__":
    belt=TypedBelt(Stream.PAYLOAD)
    roots,nodes=geometry.shapes(128)
    leaves=[]
    def full(shape,start):
        s=nodes[shape]
        if s.left is None:
            out=Item(1,True,leaves[start])
        else:
            out=joined(Stream.PAYLOAD,full(s.left,start),full(s.right,start+nodes[s.left].count))
        assert (out.count,out.perfect)==(s.count,s.perfect)
        return out
    reads=0
    for n in range(1,129):
        h=sha256(b"real row"+bytes([n])).digest()
        leaves.append(h)
        belt.append_leaf(h)
        assert commitment(Stream.PAYLOAD,full(roots[n],0))==belt.root
        for j,leaf in enumerate(leaves):
            path=geometry.point(belt,j)
            assert geometry.recover(128,n,j,leaf,path)==belt.root
            rejected(geometry.recover,128,n,j,leaf,path+(bytes(32),))
            reads+=1
    print("independent full closures",len(roots)-1,"detached MMB positions",reads,"distinct shapes",len(nodes))
