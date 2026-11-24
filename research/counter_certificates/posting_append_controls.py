"""Independent count-first, complete-position, and previously counted RFC append controls."""

from itertools import chain

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from length_hidden_append import check_suffix,suffix_root
from monotone_graph import Reader
from ordered_positions import encode as ef_encode,decode as ef_decode
from packed_digit_runs import require
from vindex_cardinality import measured,spine
from vindex_history import fold,leaf,uint


def count_proof(cut,positions):
    n=cut.n
    heights=spine(n)
    exact=measured(heights)
    packet=bytearray(b'CNT1'+varint(n)+varint(positions[n-1]))
    end=0
    for h in heights:
        start=end
        end+=1<<h
        if h in exact:
            packet.extend(varint(positions[end-1]))
            for j in range(h):
                packet.extend(cut.subroot(end-(1<<(j+1)),1<<j))
        else:
            packet.extend(cut.subroot(start,1<<h))
    return bytes(packet)


def position_proofs(cut,positions,start,old_end):
    old=positions[:cut.n]
    previous=start-1
    gaps=bytearray(b'GAP1')
    for v in old:
        gaps.extend(varint(v-previous-1))
        previous=v
    return bytes(gaps),b'EFA1'+varint(cut.n)+ef_encode(start,old_end,old)


def known_count_proof(cut):
    """External authentication of cut.n is an input to this distinct control."""
    n=cut.n
    if n.bit_count()<=1:
        return b''
    start=0
    peaks=[]
    for h in reversed(range(n.bit_length())):
        if n>>h&1:
            peaks.append(cut.subroot(start,1<<h))
            start+=1<<h
    return b''.join(peaks)


def read_known(old_root,start,old_end,new_end,new,packet,n):
    new=check_suffix(old_root,start,old_end,new_end,new,packet)
    require(uint(n) and n<=old_end-start and (old_root is None)==(n==0),'incompatible externally authenticated count')
    heights=tuple(h for h in reversed(range(n.bit_length())) if n>>h&1)
    if len(heights)>1:
        require(len(packet)==32*len(heights),'incorrect count-backed compact range size')
        peaks=[packet[j:j+32] for j in range(0,len(packet),32)]
        require(fold(peaks)==old_root,'incorrect count-backed previous frontier')
    else:
        require(not packet,'unused count-backed previous frontier')
        peaks=[old_root] if n else []
    return suffix_root([],peaks,new,heights,0,None) if n or new else None


def read_control(old_root,start,old_end,new_end,new,packet):
    new=check_suffix(old_root,start,old_end,new_end,new,packet)
    require(old_root is not None and new,'cold controls require a genuine old value and a nonempty suffix')
    old,fresh=control_pair(start,old_end,new,packet)
    require(old==old_root,'old posting control differs')
    return fresh


def control_pair(start,old_end,new,packet):
    """Caller validates the nonempty ordered raw suffix and authenticates the returned old root."""
    src=Reader(packet)
    tag=src.take(4)
    if tag==b'CNT1':
        n=natural(src)
        last=natural(src)
        require(0<n<=last-start+1 and last<old_end,'impossible old count')
        heights=spine(n)
        exact=measured(heights)
        peaks=[]
        previous=start-1
        for h in heights:
            if h in exact:
                at=natural(src)
                require(previous<at<last,'old count endpoint is outside the posting sequence')
                previous=at
                node=leaf(at)
                for _ in range(h):
                    node=TreeHash.join(src.take(32),node)
            else:
                node=src.take(32)
            peaks.append(node)
        src.done()
        return fold([*peaks,leaf(last)]),suffix_root([],peaks,chain((last,),new),heights,0,None)
    require(tag in (b'GAP1',b'EFA1'),'unknown cold control')
    _,before,after=full_pair(start,old_end,new,src,tag)
    return before,after


def full_pair(start,old_end,new,src,tag):
    """Return the actual count and both RFC roots after checking a full old-position representation."""
    def old_positions():
        if tag==b'EFA1':
            n=natural(src)
            yield from ef_decode(start,old_end,n,src.take(len(src.data)-src.at))
            return
        require(tag in (b'GAP1',b'RUN1'),'unknown cold control')
        previous=start-1
        while src.at<len(src.data):
            first=previous+natural(src)+1
            run=natural(src)+1 if tag==b'RUN1' else 1
            require(first+run<=old_end,'old gap exceeds cutoff')
            yield from range(first,first+run)
            previous=first+run-1
    # Check the old root and extend the very same compact range without rehashing old leaves.
    stack=[]
    def append(values):
        for v in values:
            node=leaf(v)
            h=0
            while stack and stack[-1][0]==h:
                node=TreeHash.join(stack.pop()[1],node)
                h+=1
            stack.append((h,node))
    append(old_positions())
    require(stack,'missing prior values')
    n=sum(1<<h for h,_ in stack)
    before=fold([node for _,node in stack])
    append(new)
    return n,before,fold([node for _,node in stack])
