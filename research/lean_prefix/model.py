"""The same trees with smaller eager descriptor normalization.

Only descriptor representation changes. The default public proof-planning
rule expands binary meta perfect trees through height one, instead of three.
"""
from dataclasses import asdict
import importlib.util
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('lean_frozen_syntactic',HERE.parent/'syntactic_prefix/model.py')
base=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=base
spec.loader.exec_module(base)
Profile,prior,imported,expanded=base.Profile,base.prior,base.imported,base.expanded
SourceLayout,Opaque=base.SourceLayout,base.Opaque


class Factory(base.Factory):
    def __init__(self,profile,normalization_height=1):
        super().__init__(profile)
        assert 0 <= normalization_height <= 3
        self.normalization_height=normalization_height
        self.normalization_size=1<<normalization_height

    def perfect(self,seq,a,height):
        width=1<<height
        assert 0 <= a and a+width <= seq.length
        if isinstance(seq,base.SourceLeaves):
            return self.physical(a,height)
        if height==0:
            return seq.input(a)
        if height <= self.normalization_height:
            return self.join(self.perfect(seq,a,height-1),self.perfect(seq,a+width//2,height-1))
        return base.Node(seq.boundary(a),seq.boundary(a+width),('meta_perfect',seq.fragment(a,a+width),height),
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
        if b-a <= self.normalization_size:
            return self.join(*children())
        return base.Node(seq.boundary(a),seq.boundary(b),
                         ('range_fold',seq.fragment(a,b),layout.height_counts(hi,lo)),children,self.work)

    def belt_fold(self,seq,layout,lo):
        above=layout.cuts & ~((1<<lo)-1)
        hi=(above & -above).bit_length()-1 if above else layout.t-1
        if hi==layout.t-1:
            return self.range_fold(seq,layout,hi,lo)
        b=layout.n-layout.tail(lo)
        def children():
            return self.belt_fold(seq,layout,hi+1),self.range_fold(seq,layout,hi,lo)
        if b <= self.normalization_size:
            return self.join(*children())
        return base.Node(seq.boundary(0),seq.boundary(b),
                         ('belt_fold',seq.fragment(0,b),layout.height_counts(layout.t-1,lo)),children,self.work)

    def flat_fold(self,seq,end):
        if end==1:
            return seq.input(0)
        def children():
            return self.flat_fold(seq,end-1),seq.input(end-1)
        if end <= self.normalization_size:
            return self.join(*children())
        return base.Node(seq.boundary(0),seq.boundary(end),('flat_fold',seq.fragment(0,end)),children,self.work)


def plan(m,n,profile,kind='nested',normalization_height=1):
    assert 0 < m < n
    f=Factory(profile,normalization_height)
    old,new=f.root(m,kind),f.root(n,kind)
    cut,prefix=base.lazy.common_cut(old,new,f.work)
    a,b=base.closing_program(old,cut[:prefix]),base.closing_program(new,cut)
    return cut,prefix,a,b,asdict(f.work)


def path(n,index,profile,kind='nested',normalization_height=1):
    assert 0 <= index < n
    f=Factory(profile,normalization_height)
    node,steps=f.root(n,kind),[]
    while node.size>1:
        children=node.children()
        slot=next(i for i,x in enumerate(children) if x.start <= index < x.end)
        steps.append((slot,tuple(x for i,x in enumerate(children) if i!=slot)))
        node=children[slot]
    assert node.start==index
    return tuple(reversed(steps)),asdict(f.work)


def opaque_plan(m,n,limit=0):
    f=Factory(Profile(2,0))
    old,new=f.bag(Opaque(m,f),limit),f.bag(Opaque(n,f),limit)
    cut,prefix=base.lazy.common_cut(old,new,f.work)
    return cut,prefix,base.closing_program(old,cut[:prefix]),base.closing_program(new,cut),asdict(f.work)
