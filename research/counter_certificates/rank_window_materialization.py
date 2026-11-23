"""One native raw-operand allocation for every contiguous window of an authenticated key."""

from collections import defaultdict
from original_anchor_projection import coordinates
from rank_page_cover import split_size
from packed_digit_runs import require


def fixed_groups(n,points,k):
    """Return consecutive positive-rank groups. An absent operand means use the independently held raw head."""
    coordinates(n,points);u=len(points)
    require(type(k) is int and 0<=k<=u,'invalid native raw operand limit')
    if not u:return []
    if not k:return [(0,u,None)]
    if k==u:return [(i,i+1,(p,1)) for i,p in enumerate(points)]
    padded=1<<(n-1).bit_length()
    def tight(i,j):
        left,right=points[i],points[j-1]
        width=1<<(left^right).bit_length()
        start=left//width*width
        return start,min(n-start,width)
    if 8*k<=7*u:
        cells=1<<(k.bit_length()-1);width=padded//cells
        groups=[];i=0
        for j in range(1,u+1):
            if j==u or points[j]//width!=points[i]//width:
                groups.append((i,j,tight(i,j)));i=j
        return groups
    cells=1<<max(0,(u//4).bit_length()-1);width=padded//cells
    eligible=[];i=0
    while i+1<u:
        if points[i]//width==points[i+1]//width:
            eligible.append(i);i+=2
        else:i+=1
    d=u-k
    require(len(eligible)>=d,'insufficient short raw pairs')
    first={eligible[j*len(eligible)//d] for j in range(d)}
    groups=[];i=0
    while i<u:
        j=i+1+int(i in first)
        groups.append((i,j,tight(i,j)));i=j
    return groups


def opening_words(n,points,groups,ranks):
    """Issued group handles are already licensed. Return unique opaque native siblings actually used."""
    ranks=set(ranks);targets={points[i] for i in ranks}
    requested=defaultdict(set)
    for a,b,span in groups:
        require(0<=a<b<=len(points),'invalid rank group')
        select={points[i] for i in range(a,b) if i in ranks}
        if select:requested[span or (0,n)].update(select)
    known={(p,1) for p in targets};needed=set();computed=set()
    def expose(lo,size,wanted):
        if not wanted:
            needed.add((lo,size));return
        if size==1:return
        step=split_size(size)
        left={j for j in wanted if j<lo+step}
        expose(lo,step,left);expose(lo+step,size-step,wanted-left)
        computed.add((lo,size))
    for (lo,size),wanted in requested.items():expose(lo,size,wanted)
    return needed-known-computed
