"""Fresh-format control committing the native RFC value and its count in one Patricia value."""

from hashlib import sha256

from compact_manifest_projection import natural
from ct_semantic_index import varint
from length_hidden_append import check_suffix,suffix_root
from monotone_graph import Reader
from packed_digit_runs import require
from posting_append_controls import full_pair,known_count_proof
from vindex_external_audit import verify_lookup
from vindex_history import digest,fold,uint,verify_positions


def value(n,root):
    require(uint(n),'invalid posting count')
    if n==0:
        require(root is None,'nonempty posting root at zero count')
        return None
    require(digest(root),'invalid counted posting binding')
    return sha256(b'CT-counted-posting-1'+varint(n)+root).digest()


def compact(cut):
    n=cut.n
    if not n:
        return b''
    return b'CPK1'+varint(n)+(cut.root if n.bit_count()==1 else known_count_proof(cut))


def pair(start,old_end,new_end,new,packet):
    new=check_suffix(None,start,old_end,new_end,new,packet)
    require(new,'unused counted posting witness')
    if not packet:
        return None,value(len(new),suffix_root([],[],new,[],0,None))
    src=Reader(packet)
    tag=src.take(4)
    if tag==b'CPK1':
        n=natural(src)
        require(0<n<=old_end-start,'illegal prior posting cardinality')
        heights=[h for h in reversed(range(n.bit_length())) if n>>h&1]
        peaks=[src.take(32) for _ in heights]
        src.done()
        old=fold(peaks)
        after=suffix_root([],peaks,new,heights,0,None)
    else:
        n,old,after=full_pair(start,old_end,new,src,tag)
    return value(n,old),value(n+len(new),after)


def window(map_root,name,n,original_root,point,start,end,lo,hi,latest,opening):
    require(uint(n) and n<=end-start,'impossible indexed posting count')
    verify_lookup(map_root,name,value(n,original_root),point)
    return verify_positions(original_root,start,end,lo,hi,latest,opening)
