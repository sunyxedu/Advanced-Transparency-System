"""Apply the common output-conditioned position menu to adjacent-key AVL proofs."""

from catalog_returned_runs import positions,unpositions
from compact_manifest_projection import natural
from ct_semantic_index import varint
from external_prefix_caps import encode,decode
from monotone_graph import Reader
from packed_digit_runs import require
from vindex_cold_public import decode_increasing,encode_increasing


HIT=b"GIP1"
MISS=b"GIA1"


def _miss(v,out):
    if len(v)==2:out.extend(b"\0"+varint(v[0])+v[1])
    elif v[0]==0:
        _,k,n,p=v
        out.extend(b"\1"+varint(len(k))+k+varint(n)+p)
    else:
        out.append(2);_miss(v[1],out);_miss(v[2],out)


def _unmiss(r):
    t=r.number(1)
    if t==0:return [natural(r),r.take(32)]
    if t==1:return [0,r.take(natural(r)),natural(r),r.take(32)]
    require(t==2,"invalid native gap opcode")
    return [1,_unmiss(r),_unmiss(r)]


def pack(pin,lo,hi,last,wire):
    obj=decode(wire)
    if obj[0]==b"GAvNxMis":
        out=bytearray(MISS);_miss(obj[1],out);return bytes(out)
    _,flags,heights,words,n,post=obj
    a,tape,guards,sides=post;ps=decode_increasing(tape)
    which,data=positions(ps,lo,hi)
    reverse=n-a<a
    out=bytearray(HIT+bytes([which+4*reverse])+varint(n-1)+varint(pin.height-1-len(heights)))
    codes=0;h=1
    for i,peer in enumerate(reversed(heights)):
        c=peer-h+1
        require(0<=c<=2,"illicit native AVL height")
        codes |= c<<(2*i)
        h=max(h,peer)+1
    require(h==pin.height,"wrong original point height")
    out.extend(codes.to_bytes((len(heights)+3)//4,"little")+flags+varint(n-a if reverse else a))
    if ps:out.extend(varint(len(data))+data)
    before=a>0 and (not last or not ps)
    for i,(p,v) in enumerate(guards):out.extend(varint(lo-1-p if i==0 and before else p-hi)+v)
    return bytes(out+words+sides)


def expand(pin,lo,hi,last,wire,count):
    r=Reader(wire)
    tag=r.take(4)
    if tag==MISS:
        out=[b"GAvNxMis",_unmiss(r)]
        r.done();return encode(out)
    require(tag==HIT,"unknown ordered query codec")
    flags=r.number(1);require(flags<8,"unknown point flags")
    n=natural(r)+1;depth=pin.height-1-natural(r)
    require(0<=depth<pin.height and 0<n<=pin.occurrences,"invalid path framing")
    codes=int.from_bytes(r.take((depth+3)//4),"little")
    require(codes>>(2*depth)==0,"unused AVL codes")
    dirs=r.take((depth+7)//8)
    heights=[];h=1
    for _ in range(depth):
        c=codes&3;codes>>=2
        peer=h+c-1
        require(c<3 and peer>=1,"invalid old peer height")
        heights.append(peer);h=1+max(h,peer)
    require(h==pin.height,"wrong outer height")
    a=natural(r)
    if flags&4:a=n-a
    require(0<=a<=n,"invalid returned rank")
    ps=unpositions(flags&3,r.take(natural(r)) if count else b"",lo,hi,count)
    b=a if last else a+count
    before=bool(a) and (not last or not count)
    guards=[]
    if before:guards.append([lo-1-natural(r),r.take(32)])
    if b<n:guards.append([hi+natural(r),r.take(32)])
    peers=r.take(32*depth)
    return encode([b"GAvNxHit",dirs,bytes(reversed(heights)),peers,n,
                   [a,encode_increasing(ps),guards,r.take(len(r.data)-r.at)]])
