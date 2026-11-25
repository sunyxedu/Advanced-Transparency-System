"""Single hash-path membership and adjacent-leaf absence with the same cumulative native postings."""

from hashlib import sha256

from external_prefix_caps import encode,decode
from grouped_incidence_avl import GENESIS
from grouped_incidence_query import question,posting_proof,posting_check
from incidence_directory import key_id,hashes
from incidence_merkle import is_hash,word
from packed_digit_runs import require


def pair(a,b):
    ah,av=a;bh,bv=b
    require(abs(ah-bh)<=1,"unbalanced native path")
    return 1+max(ah,bh),sha256(b"GrpAvN01"+bytes([ah,bh])+av+bv).digest()


def contour(v,known):
    if v not in known:return [v.h,v.cached]
    if v.h==1:return [0,v.name,v.n,v.post.digest]
    return [1,contour(v.left,known),contour(v.right,known)]


def restore(v,events):
    if len(v)==2:
        h,d=v
        require(type(h) is int and 0<h<128 and is_hash(d),"invalid sibling ref")
        events.append(None)
        return h,d
    if v[0]==0:
        _,k,n,p=v;require(type(n) is int and 0<n<1<<64 and is_hash(p),"invalid old key")
        events.append(k)
        return 1,sha256(b"GrpAvRow"+key_id(k)+word(n)+p).digest()
    require(len(v)==3 and v[0]==1,"not an ordered Merkle contour")
    return pair(restore(v[1],events),restore(v[2],events))


def serve(pin,tree,positions,t,key,lo,hi,*,latest=False):
    question(pin,t,key,lo,hi,latest)
    if lo==hi or tree is None:return b"",[],0
    v=tree;neighbor=None;known=set();flags=0;peers=bytearray();depths=bytearray()
    while v.h>1:
        known.add(v)
        if key<v.name:
            next_v,peer=v.left,v.right;neighbor=peer
        else:
            next_v,peer=v.right,v.left;flags|=1<<len(depths)
        depths.append(peer.h);peers.extend(peer.cached);v=next_v
    known.add(v)
    if v.name!=key:
        if key>v.name and neighbor is not None:
            while neighbor.h>1:
                known.add(neighbor);neighbor=neighbor.left
            known.add(neighbor)
        return encode([b"GAvNxMis",contour(tree,known)]),[],len(known)
    proof,ps=posting_proof(v,positions.for_row(v) if hasattr(positions,"for_row") else positions[key],lo,hi,latest)
    bits=flags.to_bytes((len(depths)+7)//8,"little")
    return encode([b"GAvNxHit",bits,bytes(depths),bytes(peers),v.n,proof]),ps,len(known)


def read(pin,t,key,lo,hi,wire,records,*,latest=False):
    kid=question(pin,t,key,lo,hi,latest)
    if lo==hi or pin==GENESIS:
        require(not wire and not records,"unexpected empty map evidence")
        return []
    if wire[:4] in (b"GIP1",b"GIA1"):
        from grouped_incidence_codec import expand
        wire=expand(pin,lo,hi,latest,wire,len(records))
    data=decode(wire)
    if data[0]==b"GAvNxMis":
        require(len(data)==2 and not records,"unexpected absence contents")
        marks=[]
        root=restore(data[1],marks)
        ordered=(marks[0] is not None and key<marks[0] or marks[-1] is not None and marks[-1]<key
                 or any(a is not None and b is not None and a<key<b for a,b in zip(marks,marks[1:])))
        require(root==(pin.height,pin.root) and ordered,"unproven old gap")
        return []
    tag,bits,heights,words,n,proof=data
    siblings=hashes(words)
    require(tag==b"GAvNxHit" and type(n) is int and 0<n<=pin.occurrences and type(bits) is bytes
            and len(bits)==(len(heights)+7)//8 and int.from_bytes(bits,"little")>>len(heights)==0
            and len(heights)==len(siblings) and all(0<h<128 for h in heights),"invalid ordered membership path")
    post,ps=posting_check(n,pin.through,lo,hi,latest,proof,records)
    root=(1,sha256(b"GrpAvRow"+kid+word(n)+post).digest())
    for i in reversed(range(len(heights))):
        peer=(heights[i],siblings[i])
        root=pair(peer,root) if bits[i//8]>>(i%8)&1 else pair(root,peer)
    require(root==(pin.height,pin.root),"unrelated registered single root")
    return list(zip(ps,records,strict=True))
