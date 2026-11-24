"""Make an ordinary old native page using earlier compact peaks already present in a donated page."""

from bisect import bisect_right
from dataclasses import dataclass
from io import BytesIO

from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require
from vindex_history import Page,fold,leaf
from vindex_portable_old import render


def blocks(n):
    pos=0
    for h in reversed(range(n.bit_length())):
        if n&(1<<h):
            yield pos,1<<h
            pos+=1<<h


@dataclass(frozen=True)
class Seam:
    count_hint:int
    hashes:tuple

    def known(self):
        return dict(zip(blocks(self.count_hint),self.hashes,strict=True))


def find_seam(page,old_root):
    """Try exposed compact block ends as untrusted hints; the final authority is the old page check."""
    if old_root is None:return None
    seen=[]
    for (start,n),h in zip(blocks(page.preceding),page.peaks,strict=True):
        seen.append(h)
        if fold(seen)==old_root:return Seam(start+n,tuple(seen))
    return None


def known_last(seam,before,dictionary):
    if not (seam.count_hint&1) or dictionary is None:return None
    p=dictionary.get(seam.hashes[-1]);return p if p is not None and p<before else None


def covered(p,low):return not p.preceding or p.positions[0]<=low


def reconstruct(seam,residual,root,before,low,dictionary=None,*,start_index=0):
    """Return legacy page bytes, after checking the original old root, cursor and reporting boundary."""
    m=seam.count_hint;last=known_last(seam,before,dictionary);r=BytesIO(residual)
    if not residual:
        require(last is not None,'no known last ordinal');count=1
    else:count=natural(r)+1
    require(1<=count<=m,'unknown old prefix length');start=m-count;known=seam.known()
    peaks=tuple(known[slot] if slot in known else take(r,32) for slot in blocks(start));values=[];previous=-1
    for _ in range(count-int(last is not None)):
        p=previous+natural(r)+1;require(p<before,'old ordinal outside cutoff');values.append(p);previous=p
    if last is not None:values.append(last)
    require(r.read(1)==b'','unused residual material')
    body=render(start,peaks,values);p=Page.parse(body,start_index,before)
    require(covered(p,low) and fold(p.frontier(p.end)[0])==root,'old root verification or coverage failed')
    return body


def residual(seam,positions,tree,before,low,dictionary=None,*,start_index=0):
    """Shortest of these honestly ranked suffix residuals for a given old window and exposed seam."""
    m=len(positions);require(m==seam.count_hint and m>0,'a count hint does not describe this honest old source')
    root=tree.at(m).root;last=known_last(seam,before,dictionary)
    require(last is None or last==positions[-1],'inconsistent old leaf hint')
    if last is not None and (m==1 or last<=low):
        return b'',reconstruct(seam,b'',root,before,low,dictionary,start_index=start_index)
    newest=max(0,bisect_right(positions,low)-1);known=seam.known();end=m-int(last is not None)
    gaps=[len(varint(positions[i]-positions[i-1]-1)) for i in range(1,end)];suffix=sum(gaps);best=None
    for start in range(newest+1):
        hashes=sum(slot not in known for slot in blocks(start));records=(len(varint(positions[start]))+suffix if start<end else 0)
        candidate=(len(varint(m-start-1))+32*hashes+records,start)
        if best is None or candidate<best:best=candidate
        if start<len(gaps):suffix-=gaps[start]
    size,start=best;out=bytearray(varint(m-start-1));src=tree.at(m)
    for slot in blocks(start):
        if slot not in known:out.extend(src.subroot(*slot))
    previous=-1
    for p in positions[start:end]:out.extend(varint(p-previous-1));previous=p
    data=bytes(out);require(len(data)==size,'incorrect residual price');return data,reconstruct(seam,data,root,before,low,dictionary,start_index=start_index)


def binary_old(positions,tree,before,low,*,start_index=0):
    """Smallest indexed ordinary native page after binary compact-range and gap coding, without a donor."""
    n=len(positions);last=max(0,bisect_right(positions,low)-1);require(n>0 and positions[-1]<before,'incorrect original extents')
    gaps=[len(varint(positions[i]-positions[i-1]-1)) for i in range(1,n)];suffix=sum(gaps);best=None
    for start in range(last+1):
        candidate=(len(varint(start))+32*start.bit_count()+len(varint(positions[start]))+suffix,start)
        if best is None or candidate<best:best=candidate
        if start<len(gaps):suffix-=gaps[start]
    size,start=best;out=bytearray(varint(start));src=tree.at(n)
    for slot in blocks(start):out.extend(src.subroot(*slot))
    prev=-1
    for p in positions[start:]:out.extend(varint(p-prev-1));prev=p
    require(len(out)==size,'incorrect binary old page price');r=BytesIO(out);a=natural(r);peaks=[take(r,32) for _ in blocks(a)];indices=[];last=-1
    while r.tell()<len(out):last+=natural(r)+1;indices.append(last)
    body=render(a,peaks,indices);page=Page.parse(body,start_index,before)
    require(covered(page,low) and fold(page.frontier(page.end)[0])==src.root,'binary native projection failed at the old root')
    return bytes(out),body
