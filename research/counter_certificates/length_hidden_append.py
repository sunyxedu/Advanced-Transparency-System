"""Authenticate canonical append to an original RFC posting digest without a trusted old count."""

from collections.abc import Sequence
from itertools import chain

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from compact_manifest_projection import natural
from monotone_graph import Reader
from packed_digit_runs import require
from vindex_cardinality import measured,spine
from vindex_history import digest,fold,leaf,uint


def constraints(m,r,H,carry):
    """Each old perfect peak needs an exact height, a minimum height, or its digest alone."""
    low=[i for i in reversed(range(r.bit_length())) if r>>i&1]
    high=m-len(low)
    require(0<=high<=64 and m<=64 and 0<=r<1<<H,'invalid split of the old right spine')
    exact=measured(low)
    need=[('min',0)]*high+[('equal',i) if i in exact else ('min',0) for i in low]
    if high:
        need[high-1]='min',H
    if carry is not None:
        require(0<=carry<=high,'unavailable block carry')
        if carry:
            need[high-carry]='equal',H+carry-1
        if high>carry:
            need[high-carry-1]='min',H+carry+1
    require(all(0<=d<64 for _,d in need),'impossible old perfect subtree depth')
    return high,low,need


def suffix_root(high,low,values,heights,H,carry):
    stack=list(zip(heights,low,strict=True))
    for v in values:
        piece=leaf(v);height=0
        while stack and stack[-1][0]==height:
            piece=TreeHash.join(stack.pop()[1],piece)
            height+=1
        stack.append((height,piece))
    tail=[node for _,node in stack]
    if carry is not None:
        require(stack[0][0]==H and len(stack)>1,'incorrect nonterminal full block')
        combined=tail[0]
        for peak in reversed(high[len(high)-carry:]):
            combined=TreeHash.join(peak,combined)
        return fold([*high[:len(high)-carry],combined,*tail[1:]])
    return fold([*high,*tail])


def check_suffix(old_root,start,old_end,new_end,appended,packet):
    require((old_root is None or digest(old_root)) and all(uint(x) for x in (start,old_end,new_end))
            and start<=old_end<=new_end and type(packet) is bytes,'invalid original posting range')
    new=appended if isinstance(appended,Sequence) else tuple(appended)
    require(all(uint(v) and old_end<=v<new_end for v in new) and
            all(new[i-1]<new[i] for i in range(1,len(new))),'unordered or out-of-range appended position')
    return new


def read(old_root,start,old_end,new_end,appended,packet):
    new=check_suffix(old_root,start,old_end,new_end,appended,packet)
    if not new:
        require(not packet,'unused opening for an unchanged value root')
        return old_root
    old,fresh=shape_pair(start,old_end,new,packet)
    require(old==old_root,'old posting digest or certified right-spine shape differs')
    return fresh


def shape_pair(start,old_end,new,packet):
    """Caller validates the nonempty ordered raw suffix and authenticates the returned old root."""
    H=len(new).bit_length()  # ceil(log2(k+1)), k>=1
    if not packet:
        return None,suffix_root([],[],new,[],H,None)
    src=Reader(packet)
    version=src.take(4)
    require(version in (b'LHA1',b'LHA2'),'wrong length-hidden append proof')
    def position():
        return src.number(8) if version==b'LHA1' else natural(src)
    last=position()
    m=src.number(1)
    r=natural(src)
    require(start<=last<old_end and m<=(last-start).bit_length(),'old rightmost position or spine is impossible')
    amount=r+len(new)+1
    carry=src.number(1) if amount>1<<H else None
    high,heights,need=constraints(m,r,H,carry)
    peaks=[]
    prior=start-1
    for kind,d in need:
        if kind=='min' and not d:
            peaks.append(src.take(32))
            continue
        at_leaf=True
        if kind=='min':
            flag=src.number(1)
            require(flag<=1,'unknown height lower-bound witness')
            at_leaf=bool(flag)
        if at_leaf:
            p=position()
            require(prior<p<last,'old peak endpoint outside authentic order')
            prior=p
            current=leaf(p)
        else:
            current=src.take(32)
        for _ in range(d):
            current=TreeHash.join(src.take(32),current)
        peaks.append(current)
    src.done()
    old=fold([*peaks,leaf(last)])
    return old,suffix_root(peaks[:high],peaks[high:],chain((last,),new),heights,H,carry)


def make(cut,positions,k):
    """An honest original archive supplies cut.subroot(start,width) and the true posting ordinals."""
    n=cut.n
    require(type(k) is int and 0<=k<1<<64 and n<=len(positions),'invalid original issuance or append extent')
    if not n or not k:
        return b''
    H=k.bit_length()
    B=1<<H
    r=(n-1)%B
    heights=spine(n)
    packet=bytearray(b'LHA2'+varint(positions[n-1])+bytes([len(heights)])+varint(r))
    carry=None
    if r+k+1>B:
        carry=0
        for h in reversed([i for i in heights if i>=H]):
            if h!=H+carry:
                break
            carry+=1
        packet.append(carry)
    _,_,need=constraints(len(heights),r,H,carry)
    end=0
    for height,(kind,d) in zip(heights,need,strict=True):
        start=end;end+=1<<height
        if kind=='min' and not d:
            packet.extend(cut.subroot(start,1<<height))
            continue
        require(d<=height and (kind!='equal' or d==height),'bad honest old height requirements')
        if kind=='min':
            packet.append(int(d==height))
        base=height-d
        if not base:
            packet.extend(varint(positions[end-1]))
        else:
            packet.extend(cut.subroot(end-(1<<base),1<<base))
        for j in range(base,height):
            packet.extend(cut.subroot(end-(1<<(j+1)),1<<j))
    return bytes(packet)
