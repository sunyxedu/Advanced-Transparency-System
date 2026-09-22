"""Public lazy shapes without keys, structural equality or eager expansion."""
from pathlib import Path
import importlib.util
import sys

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('guided_frozen_shapes',HERE.parent/'syntactic_prefix/model.py')
base=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=base
spec.loader.exec_module(base)
Profile,Node=base.Profile,base.Node


class Factory(base.Factory):
    def physical(self,start,height):
        p=self.profile
        def children():
            width=p.width(height-1)
            return tuple(self.physical(start+i*width,height-1) for i in range(p.arity(height)))
        return Node(start,start+p.width(height),None,children,self.work)

    def join(self,a,b):
        assert a.end==b.start
        return Node(a.start,b.end,None,lambda:(a,b),self.work)

    def perfect(self,seq,a,height):
        width=1<<height
        assert 0 <= a and a+width <= seq.length
        if isinstance(seq,base.SourceLeaves):
            return self.physical(a,height)
        if height==0:
            return seq.input(a)
        return Node(seq.boundary(a),seq.boundary(a+width),None,
                    lambda:(self.perfect(seq,a,height-1),self.perfect(seq,a+width//2,height-1)),self.work)

    def range_fold(self,seq,layout,hi,lo):
        a,b=layout.n-layout.tail(hi+1),layout.n-layout.tail(lo)
        if hi==lo:
            return self.perfect(seq,a,layout.height(lo))
        if hi==lo+1 and layout.height(hi)==layout.height(lo):
            if not isinstance(seq,base.SourceLeaves) or self.profile.arity(layout.height(lo)+1)==2:
                return self.perfect(seq,a,layout.height(lo)+1)
        def children():
            right,_=layout.peak(lo)
            return self.range_fold(seq,layout,hi,lo+1),self.perfect(seq,right,layout.height(lo))
        return Node(seq.boundary(a),seq.boundary(b),None,children,self.work)

    def belt_fold(self,seq,layout,lo):
        above=layout.cuts & ~((1<<lo)-1)
        hi=(above & -above).bit_length()-1 if above else layout.t-1
        if hi==layout.t-1:
            return self.range_fold(seq,layout,hi,lo)
        b=layout.n-layout.tail(lo)
        return Node(seq.boundary(0),seq.boundary(b),None,
                    lambda:(self.belt_fold(seq,layout,hi+1),self.range_fold(seq,layout,hi,lo)),self.work)

    def flat_fold(self,seq,end):
        if end==1:
            return seq.input(0)
        return Node(seq.boundary(0),seq.boundary(end),None,
                    lambda:(self.flat_fold(seq,end-1),seq.input(end-1)),self.work)
