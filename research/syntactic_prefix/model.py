"""Lazy wide-radix shapes with exact shared-prefix descriptors.

This diagnostic charges range selection and never enumerates the binary high
forest. Equality is sufficient for tree equality, not necessarily necessary.
"""
from collections import Counter
from dataclasses import asdict, dataclass
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def imported(name,path):
    spec = importlib.util.spec_from_file_location(name,path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


lazy = imported('syntactic_frozen_lazy',HERE.parent/'lazy_consistency_shapes/model.py')
prior = imported('syntactic_frozen_wide',HERE.parent/'radix_four/model.py')
Profile = prior.Profile


@dataclass
class Work(lazy.Work):
    source_layouts: int = 0
    low_count_steps: int = 0
    low_height_entries: int = 0
    height_probes: int = 0
    count_queries: int = 0


class SourceLayout(lazy.Layout):
    """A scaled binary core plus O(bL) explicit bottom peaks.

    With W=b^L, A=((b-2)W+1)/(b-1), the high forest is the binary
    forest at max(0,floor((n+A)/W)-1). The remaining low peaks are explicit.
    """
    def __init__(self,n,profile,work):
        assert n > 0
        self.n,self.profile,self.work = n,profile,work
        work.source_layouts += 1
        b,L = profile.low_radix,profile.low_levels
        self.scale = b**L
        shift = ((b-2)*self.scale+1)//(b-1)
        core_n = n if L==0 else max(0,(n+shift)//self.scale-1)
        self.core = lazy.Layout(core_n,work) if core_n else None
        self.low = []
        if L:
            for h in range(L+1):
                work.low_count_steps += 1
                count = profile.count(n,h)-(core_n%2 if h==L else 0)
                assert 0 <= count <= profile.arity(h+1)
                self.low.extend([h]*count)
        self.low_tail = [0]
        for h in self.low:
            self.low_tail.append(self.low_tail[-1]+profile.width(h))
        assert self.scale*core_n+self.low_tail[-1] == n
        self.t = len(self.low)+(self.core.t if self.core else 0)
        self.cuts = (self.core.cuts << len(self.low)) if self.core else 0
        # The binary core's internal splits are unchanged. Recheck only the
        # fixed bottom suffix and two neighboring core positions.
        for j in range(min(self.t-1,len(self.low)+2)):
            self.cuts &= ~(1 << j)
            left,right = self.height(j+1),self.height(j)
            arity = profile.arity(left+1)
            full = j+arity < self.t and self.height(j+arity)==left
            if left-right==2 or full:
                self.cuts |= 1 << j
        self.ranges = self.cuts.bit_count()+1

    def tail(self,k):
        assert 0 <= k <= self.t
        if k <= len(self.low):
            return self.low_tail[k]
        return self.low_tail[-1]+self.scale*self.core.tail(k-len(self.low))

    def height(self,j):
        assert 0 <= j < self.t
        self.work.height_probes += 1
        return self.low[j] if j < len(self.low) else self.profile.low_levels+self.core.height(j-len(self.low))

    def height_counts(self,hi,lo):
        assert 0 <= lo <= hi < self.t
        self.work.count_queries += 1
        b,L = self.profile.low_radix,self.profile.low_levels
        masks = [0]*max(2,b)
        if hi >= len(self.low):
            p,d = self.core.height_counts(hi-len(self.low),max(0,lo-len(self.low)))
            masks[0],masks[1] = p << L,d << L
        low_slice = self.low[lo:min(hi+1,len(self.low))]
        self.work.low_height_entries += len(low_slice)
        for h,count in Counter(low_slice).items():
            bit = 1 << h
            total = count+sum(bool(mask & bit) for mask in masks)
            for i in range(len(masks)):
                masks[i] = (masks[i] & ~bit) | (bit if i < total else 0)
        return tuple(masks)


class Node(lazy.Node):
    def children(self):
        assert self.size > 1
        if self.saved is None:
            self.saved = tuple(self.expand())
            assert 2 <= len(self.saved) <= 16
            at = self.start
            for child in self.saved:
                assert child.start == at
                at = child.end
            assert at == self.end
        return self.saved


class SourceLeaves(lazy.Leaves):
    pass


class Prefix:
    def __init__(self,seq,length):
        assert 0 < length <= seq.length
        self.seq,self.length = seq,length

    def boundary(self,a):
        assert 0 <= a <= self.length
        return self.seq.boundary(a)

    def input(self,a):
        assert 0 <= a < self.length
        return self.seq.input(a)

    def fragment(self,a,b):
        assert 0 <= a < b <= self.length
        return self.seq.fragment(a,b)


class Factory(lazy.Factory):
    def __init__(self,profile):
        super().__init__()
        self.work = Work()
        self.profile = profile

    def physical(self,start,height):
        p = self.profile
        size = p.width(height)
        def children():
            width = p.width(height-1)
            return tuple(self.physical(start+i*width,height-1) for i in range(p.arity(height)))
        return Node(start,start+size,('physical',start,height,p.low_radix,p.low_levels),children,self.work)

    def join(self,a,b):
        assert a.end == b.start
        if a.key[0]==b.key[0]=='physical' and a.key[2]==b.key[2] and self.profile.arity(a.key[2]+1)==2:
            return self.physical(a.start,a.key[2]+1)
        return Node(a.start,b.end,('join',a.key,b.key),lambda:(a,b),self.work)

    def range_fold(self,seq,layout,hi,lo):
        assert 0 <= lo <= hi < layout.t
        a,b = layout.n-layout.tail(hi+1),layout.n-layout.tail(lo)
        if hi==lo:
            return self.perfect(seq,a,layout.height(lo))
        if hi==lo+1 and layout.height(hi)==layout.height(lo):
            if not isinstance(seq,SourceLeaves) or self.profile.arity(layout.height(lo)+1)==2:
                return self.perfect(seq,a,layout.height(lo)+1)
        def children():
            right,_ = layout.peak(lo)
            return self.range_fold(seq,layout,hi,lo+1),self.perfect(seq,right,layout.height(lo))
        if b-a <= 8:
            return self.join(*children())
        return Node(seq.boundary(a),seq.boundary(b),
                    ('range_fold',seq.fragment(a,b),layout.height_counts(hi,lo)),children,self.work)

    def root(self,n,kind='nested'):
        assert kind in prior.KINDS
        layout = SourceLayout(n,self.profile,self.work)
        if kind=='flat':
            return self.belt_fold(SourceLeaves(n,self),layout,0)
        limit = 8 if kind=='nested8' else 0
        seq = lazy.Ranges(layout,limit,self)
        if kind=='buffered':
            return seq.input(0) if seq.length==1 else self.join(self.bag(Prefix(seq,seq.length-1),0),seq.input(seq.length-1))
        return self.bag(seq,limit)


def closing_program(root,cut):
    program,at,stack = [],0,[(root,False)]
    while stack:
        node,finish = stack.pop()
        if finish:
            program.append(len(node.children()))
        elif at < len(cut) and node.key==cut[at].key:
            program.append(0)
            at += 1
        else:
            stack.append((node,True))
            stack.extend((x,False) for x in reversed(node.children()))
    assert at==len(cut) and len(program)<=2*len(cut)-1
    return tuple(program)


def plan(m,n,profile,kind='nested'):
    assert 0 < m < n
    f = Factory(profile)
    old,new = f.root(m,kind),f.root(n,kind)
    cut,prefix = lazy.common_cut(old,new,f.work)
    old_program,new_program = closing_program(old,cut[:prefix]),closing_program(new,cut)
    return cut,prefix,old_program,new_program,asdict(f.work)


def path(n,index,profile,kind='nested'):
    assert 0 <= index < n
    f = Factory(profile)
    node,steps = f.root(n,kind),[]
    while node.size>1:
        children = node.children()
        slot = next(i for i,x in enumerate(children) if x.start <= index < x.end)
        steps.append((slot,tuple(x for i,x in enumerate(children) if i!=slot)))
        node = children[slot]
    assert node.start==index
    return tuple(reversed(steps)),asdict(f.work)


def expanded(node,profile):
    if node.key[0]=='physical':
        return prior.perfect(node.start,node.key[2],profile)
    return prior.join(tuple(expanded(x,profile) for x in node.children()))


class Opaque:
    """Non-unit sized immutable inputs for the syntactic append lemma."""
    def __init__(self,length,factory):
        self.length,self.factory = length,factory

    def boundary(self,a):
        assert 0 <= a <= self.length
        return a*a+7*a

    def input(self,a):
        assert 0 <= a < self.length
        return Node(self.boundary(a),self.boundary(a+1),('atom',a),lambda:(),self.factory.work)

    def fragment(self,a,b):
        assert 0 <= a < b <= self.length
        return 'atoms',a,b


def opaque_plan(m,n,limit=0):
    assert 0 < m < n
    f = Factory(Profile(2,0))
    old,new = f.bag(Opaque(m,f),limit),f.bag(Opaque(n,f),limit)
    cut,prefix = lazy.common_cut(old,new,f.work)
    return cut,prefix,closing_program(old,cut[:prefix]),closing_program(new,cut),asdict(f.work)
