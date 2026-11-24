"""Recover conservative append capacity from authentic pre-UPA height records without a supplied k."""

from dataclasses import dataclass

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from length_hidden_append import constraints
from monotone_graph import Reader
from ordinal_posting_guards import possible_heights
from packed_digit_runs import require
from universal_posting_append import Opening
from vindex_history import fold,leaf,uint


@dataclass(frozen=True)
class DecodeCost:
    syntaxes:int
    hashable:int
    authenticated:int
    native_joins:int


def recover(old_root,start,old_end,packet):
    """The candidate grammars reveal old nodes, not a trusted target length. Only the original root qualifies them."""
    src=Reader(packet);form=src.take(4)
    require(form in (b'LHA1',b'LHA2',b'GSH1',b'NSH1') and uint(start) and uint(old_end) and start<old_end,'invalid prior count-free scope')
    pos=lambda r:r.number(8) if form==b'LHA1' else natural(r)
    last=pos(src);m=src.number(1);r=natural(src)
    require(start<=last<old_end and m<=(last-start).bit_length(),'unavailable prior right edge')
    payload=packet[src.at:];formats=set()
    if form in (b'GSH1',b'NSH1'):
        # These versions already specify each guard. The sole variable field
        # left before them is the optional one-byte carry; no height loop.
        formats.add((0,None))
        if payload:formats.add((1,None))
    else:
        for H in range(1,65):
            B=1<<H
            if r>=B:continue
            probes=[]
            if r+(B>>1)+1<=B:probes.append((0,None))
            if r and payload:probes.append((1,payload[0]))
            for offset,carry in probes:
                try:_,_,needs=constraints(m,r,H,carry)
                except ValueError:continue
                formats.add((offset,tuple(needs)))
    best_peaks=None;merged=None;endpoints=None;parsed=valid=joins=0
    for offset,needs in formats:
        rd=Reader(payload[offset:]);previous=start-1;parts=[]
        try:
            for i in range(m):
                if needs is None:
                    bits=rd.number(1);depth=bits>>1;at_leaf=bool(bits&1);require(depth<64,'oversized guard')
                else:
                    kind,depth=needs[i];at_leaf=kind=='equal'
                    if kind=='min' and depth:
                        flag=rd.number(1);require(flag<=1,'invalid minimum-height flag');at_leaf=bool(flag)
                endpoint=None
                if at_leaf:
                    endpoint=pos(rd);require(previous<endpoint<last,'wrong old endpoint order');previous=endpoint;node=None
                else:node=rd.take(32)
                siblings=rd.take(32*depth);parts.append((depth,endpoint,node,siblings))
            rd.done()
        except ValueError:continue
        parsed+=1;peaks=[];guard=[];ends=[]
        for depth,p,node,siblings in parts:
            if p is not None:node=leaf(p)
            for j in range(0,len(siblings),32):node=TreeHash.join(siblings[j:j+32],node)
            joins+=depth;peaks.append(node);guard.append(('equal' if p is not None else 'min',depth));ends.append(p)
        joins+=m
        if fold([*peaks,leaf(last)])!=old_root or possible_heights(guard,start,last,ends) is None:continue
        valid+=1
        if best_peaks is None:
            best_peaks,merged,endpoints=peaks,guard,ends;continue
        require(best_peaks==peaks,'authenticated old operands disagree')
        for j,((kind,d),p) in enumerate(zip(guard,ends,strict=True)):
            prior,h=merged[j]
            if prior=='equal':require(h>=d if kind=='min' else h==d and p==endpoints[j],'inconsistent authenticated height')
            elif kind=='equal':require(d>=h,'inconsistent disclosed depth');merged[j]=kind,d;endpoints[j]=p
            else:merged[j]=kind,max(h,d)
    require(best_peaks is not None,'no interpretation opens the registered old state')
    result=possible_heights(merged,start,last,endpoints);require(result is not None,'inconsistent authenticated evidence')
    hs,fixed=result;total=0;cap=None
    for h,f in reversed(list(zip(hs,fixed,strict=True))):
        if not f:
            cap=(1<<h)-total-1;break
        total+=1<<h
    return Opening(start,old_end,old_root,last,tuple(hs),tuple(best_peaks),cap),DecodeCost(len(formats),parsed,valid,joins)
