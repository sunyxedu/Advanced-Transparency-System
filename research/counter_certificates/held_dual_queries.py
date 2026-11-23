"""Share already authenticated literal suffix rows across every complete/latest historical query in one session."""

from bisect import bisect_left
from collections import defaultdict
from types import SimpleNamespace
from ct_cold_disclosure import TreeHash
import dual_issuer_selective as native
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_source_batch import aligned_widths,fold,push_aligned


def split(req,old,raw,labels):
    c=old[0].state.size;e=old[0].index;by=defaultdict(list)
    for i,names in enumerate(labels,c):
        for k in set(names):by[k].append(i)
    earlier={};jobs=[];parts=[]
    for i,k,n,root,bi,bg,pin,origin,lo,hi,last in req:
        sequence=by.get(k,());a,b=bisect_left(sequence,max(lo,c)),bisect_left(sequence,hi)
        tail=sequence[a:b] if hi>c else ()
        right=tuple((j,raw[j-c]) for j in (tail[-1:] if last else tail));first=None
        if lo<min(hi,c) and (not last or not right):
            value=k,lo,min(hi,c),last
            if value not in earlier:
                earlier[value]=len(jobs)
                jobs.append((e,k,c,old[0].state.raw,old[0].state.mapping,old[1].root,c,old[0].state.raw,value[1],value[2],last))
            first=earlier[value]
        parts.append((first,right))
    return jobs,parts


def rawpins(req,c,front,raw,tree=None,packet=None):
    seen={};r=iter(packet) if tree is None else None;out=[];values={}
    for i,k,n,root,bi,bg,pin,h,lo,hi,last in req:
        require(values.setdefault(n,root)==root and values.setdefault(pin,h)==h,'conflicting original raw endpoint')
    suffix_peaks=list(zip(aligned_widths(0,c),front,strict=True));size=c
    for end in sorted(v for v in values if v>=c):
        require(end<=c+len(raw),'claimed raw horizon exceeds verified suffix')
        for i in range(size,end):push_aligned(suffix_peaks,1,TreeHash.leaf(raw[i-c]))
        require(fold([h for _,h in suffix_peaks])==values[end],'different suffix raw historical pin');size=end
    certified={c:fold(front),0:TreeHash.empty}
    for i,k,n,h,*_ in req:
        if n<c:require(certified.setdefault(n,h)==h,'different native raw state')
    for pin in sorted(v for v in values if v<c):
        if pin in certified:
            require(values[pin]==certified[pin],'incorrect registered original raw pin');continue
        cover=min(n for n in certified if n>pin)
        if tree is not None:path=tuple(consistency_path(tree.at(cover),pin));out.append(b''.join(path))
        else:
            blob=next(r,None);require(isinstance(blob,bytes) and len(blob)%32==0,'invalid early original consistency proof')
            path=tuple(blob[j:j+32] for j in range(0,len(blob),32))
        verify_consistency(pin,cover,values[pin],certified[cover],path)
    if r is not None:require(next(r,None) is None,'trailing original raw path')
    return out


def produce(source,old,e,req):
    x,y=old.sources['ordinary'][1],old.sources['grouped'][1];c=x.state.size
    jobs,_=split(req,(x,y),source.raw[c:],source.labels[c:]);widths=aligned_widths(0,c);front=[];p=0
    for w in widths:front.append(old.tree.at(c).subroot(p,w));p+=w
    raw=rawpins(req,c,front,source.raw[c:],source.tree)
    if not jobs:return [raw,None]
    virtual=SimpleNamespace(n=e+1,subroot=lambda a,b:bytes(32))
    body,_=native.produce(old,jobs,virtual);return [raw,body[1:]]


def read(old,req,observed,packet):
    raw,earlier=packet;rows=observed['rows'];c=observed['start']
    rawpins(req,c,observed['front'],rows,packet=raw)
    jobs,parts=split(req,old,rows,observed['labels'])
    if jobs:old_answers=native.read_native_fields(jobs,earlier)
    else:require(earlier is None,'unexpected earlier key evidence');old_answers=()
    return tuple((old_answers[i] if i is not None else ())+tail for i,tail in parts)
