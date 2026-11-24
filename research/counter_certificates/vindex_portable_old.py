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
    def __init__(self,body,before):
        self.body=body
        self.page=Page.parse(body,0,before)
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


def recover(material,old_root,old_before,low,*,search=False):
    """Return a splice recipe or None. The native receiver must check every reconstituted page.

    The usual right clip is the first withheld ordinal. Optional exhaustive
    search also locates any earlier matching old root embedded in a page with
    extra ordinals below the old time cutoff. Numeric page ranks are hints.
    """
    require(0<=low<old_before,'old full window is out of scope')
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


def rights(steps,material,root,before,low,high):
    """Independent reader check, additionally exercised by the original Go client in the driver."""
    require(0<=low<=high<=before and steps is not None,'invalid old request')
    if root is None or low==high:
        require(not steps,'extra empty-window page');return ()
    found=[];complete=False
    for step in steps:
        require(not complete and 0<=step.material<len(material),'incorrect material reference')
        m=material[step.material]
        require(1<=step.end<=len(m.page.positions),'incorrect source-page clipping')
        raw=m.to_wire(step.end);p=Page.parse(raw,0,before)
        require(fold(p.frontier(p.end)[0])==root,'projected bytes do not match the old value root')
        found.extend(v for v in p.positions if low<=v<high)
        complete=p.preceding==0 or p.positions[0]<=low
        if not complete:root,before=fold(p.peaks),p.positions[0]
    require(complete,'incomplete old-scope chain')
    return tuple(sorted(found))


def best_native_old(positions,end,low,tree):
    """Shortest single stock page for the old full window, including all mandatory later ordinals."""
    require(positions and positions[-1]<end and 0<=low<end,'no genuine old list')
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
