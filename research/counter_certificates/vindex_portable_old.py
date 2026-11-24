"""Reconstitute an old stock VIndex values response from separately licensed native page material."""

from base64 import b64encode
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from functools import cache

from packed_digit_runs import require
from vindex_history import HEADER,Page,fold


def render(preceding,peaks,positions):
    require(positions and len(peaks)==preceding.bit_count(),'invalid native values page shape')
    return b'\n'.join([HEADER,b'preceding '+str(preceding).encode(),*(b64encode(p) for p in peaks),
                       b'',*(str(v).encode() for v in positions),b''])


class Material:
    """This object makes no semantic assertion about its source. All outputs must verify at the old root."""
    def __init__(self,body,before,start=0):
        self.body=body
        self.start=start
        self.page=Page.parse(body,start,before)
        self.roots={}
        self.before=before

    def prefix(self,length):
        if length not in self.roots:
            p=self.page
            self.roots[length]=fold(p.frontier(p.preceding+length)[0])
        return self.roots[length]

    def to_wire(self,length):
        if length==len(self.page.positions):return self.body
        p=self.page
        return render(p.preceding,p.peaks,p.positions[:length])


@dataclass(frozen=True)
class Slice:
    material:int
    end:int


def recover(material,old_root,old_before,low,*,start=0,search=False):
    """Return a splice recipe or None. The native receiver must check every reconstituted page.

    The usual right clip is the first withheld ordinal. Optional exhaustive
    search also locates any earlier matching old root embedded in a page with
    extra ordinals below the old time cutoff. Numeric page ranks are hints.
    """
    require(0<=start<=low<old_before and all(m.start==start for m in material),'old window or donated indexed range differs')
    if old_root is None:return ()
    @cache
    def visit(expected,before):
        for i,m in enumerate(material):
            p=m.page;end=bisect_left(p.positions,before)
            if not end:continue
            limits=range(end,0,-1) if search else (end,)
            for stop in limits:
                if m.prefix(stop)!=expected:continue
                if p.preceding==0 or p.positions[0]<=low:
                    return (Slice(i,stop),)
                older=visit(fold(p.peaks),p.positions[0])
                if older is not None:return (Slice(i,stop),*older)
        return None
    return visit(old_root,old_before)


def rights(steps,material,root,before,low,high,*,start=0):
    """Independent reader check, additionally exercised by the original Go client in the driver."""
    require(0<=start<=low<=high<=before and steps is not None,'invalid old request')
    if root is None or low==high:
        require(not steps,'extra empty-window page');return ()
    found=[];complete=False
    for step in steps:
        require(not complete and 0<=step.material<len(material),'incorrect material reference')
        m=material[step.material]
        require(1<=step.end<=len(m.page.positions),'incorrect source-page clipping')
        raw=m.to_wire(step.end);p=Page.parse(raw,start,before)
        require(fold(p.frontier(p.end)[0])==root,'projected bytes do not match the old value root')
        found.extend(v for v in p.positions if low<=v<high)
        complete=p.preceding==0 or p.positions[0]<=low
        if not complete:root,before=fold(p.peaks),p.positions[0]
    require(complete,'incomplete old-scope chain')
    return tuple(sorted(found))


def best_native_old(positions,end,low,tree,*,start_index=0):
    """Shortest single honestly ranked native page for this old full window, including later ordinals."""
    require(positions and start_index<=positions[0]<=positions[-1]<end and 0<=start_index<=low<end,'no genuine old list')
    oldest=max(0,bisect_right(positions,low)-1)
    lengths=[len(str(p))+1 for p in positions]
    remaining=sum(lengths);best=None
    for start in range(oldest+1):
        # Native text layout, including a blank line before the decimal ordinals.
        size=len(HEADER)+len(b'\npreceding \n\n')+len(str(start))+45*start.bit_count()+remaining
        if best is None or size<best[0]:best=(size,start)
        remaining-=lengths[start]
    size,start=best;peaks=[];offset=0;cut=tree.at(len(positions))
    for h in reversed(range(start.bit_length())):
        if start&(1<<h):peaks.append(cut.subroot(offset,1<<h));offset+=1<<h
    body=render(start,peaks,positions[start:]);require(len(body)==size,'native size estimator mismatch')
    return body


class PrefixIndex:
    """Index every nonempty clip by its native root; no old or new cardinality is assumed trusted."""
    def __init__(self,material):
        from ct_cold_disclosure import TreeHash
        from vindex_history import leaf
        self.material=tuple(material)
        self.starts={m.start for m in self.material}
        self.by_root={}
        self.prior=[fold(m.page.peaks) if m.page.preceding else None for m in self.material]
        self.variants=0
        self.joins=0
        for i,m in enumerate(self.material):
            p=m.page;peaks=list(p.peaks)
            for stop,position in enumerate(p.positions,1):
                node=leaf(position);count=p.preceding+stop-1
                while count&1:
                    node=TreeHash.join(peaks.pop(),node);self.joins+=1;count>>=1
                peaks.append(node);root=fold(peaks);self.joins+=len(peaks)-1
                self.by_root.setdefault(root,[]).append((position,i,stop));self.variants+=1
        for group in self.by_root.values():group.sort()

    def recover(self,old_root,old_before,low,*,allowed=None,start=0):
        """Shortest number of native rechecks in the supplied prefix-clipping grammar."""
        from collections import deque
        require(0<=start<=low<old_before and self.starts.issubset({start}),'old window or source configuration differs')
        if old_root is None:return ()
        initial=(old_root,old_before);queue=deque([initial]);parent={initial:None};reached={}
        while queue:
            state=queue.popleft();root,before=state
            group=self.by_root.get(root,());index=reached.get(root,0)
            while index<len(group) and group[index][0]<before:
                _,i,stop=group[index];index+=1
                if allowed is not None and i not in allowed:continue
                p=self.material[i].page;step=Slice(i,stop)
                if not p.preceding or p.positions[0]<=low:
                    result=[step]
                    while parent[state] is not None:
                        state,edge=parent[state];result.append(edge)
                    return tuple(reversed(result))
                older=(self.prior[i],p.positions[0])
                if older not in parent:
                    parent[older]=(state,step);queue.append(older)
            # A larger future before can release more of this same bucket. An
            # edge already traversed has a fixed successor independent of the
            # caller's before, so it never needs to be processed twice.
            reached[root]=index
        return None



def two_prefixes(index,left,right,old_root,before,low,*,prepaid=(0,0),start=0):
    """Minimum extra named-page bytes from two required donor-prefix chains in the indexed clip grammar.

    Prefix licensing/keys are external. `left` and `right` contain IDs in one
    PrefixIndex, using the same ID for byte-identical pages of the same key.
    """
    m,n=len(left),len(right);a,b=prepaid
    require(0<=a<=m and 0<=b<=n,'invalid prepaid chain length')
    initial=set(left[:a])|set(right[:b]);best=None;checks=0
    j=n
    for i in range(a,m+1):
        def test(bound):
            nonlocal checks
            checks+=1
            return index.recover(old_root,before,low,allowed=set(left[:i])|set(right[:bound]),start=start)
        answer=test(j)
        if answer is None:continue
        while j>b:
            reduced=test(j-1)
            if reduced is None:break
            j-=1;answer=reduced
        needed=(set(left[:i])|set(right[:j]))-initial
        cost=sum(len(index.material[k].body) for k in needed)
        key=cost,i+j,i,j
        if best is None or key<best[0]:best=key,answer
    if best is None:return None,checks
    pair,answer=best
    return (pair[0],pair[2],pair[3],answer),checks
