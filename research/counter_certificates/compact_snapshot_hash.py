"""Encode the native sorted-page proof with implicit output hashes and ordered occurrence coordinates."""

from itertools import groupby

from compact_manifest_projection import Pool,get_keys,natural,put_keys
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
import ordered_positions as ef
from packed_digit_runs import require
import snapshot_hash_archive as native


def tags_wire(tags):
    out=bytearray()
    for i in range(0,len(tags),5):
        value=0
        for digit in reversed(tags[i:i+5]):
            value=3*value+digit
        out.append(value)
    return bytes(out)


def tags_read(r,count):
    for i in range(0,count,5):
        value=r.number(1)
        for _ in range(min(count-i,5)):
            yield value%3
            value//=3
        require(value==0,"noncanonical sorted shape")


def put_points(positions):
    n=len(positions)
    a,b=positions[0],positions[-1]
    header=varint(n)+varint(a)
    if n==1:
        return header
    gaps=[y-x-1 for x,y in zip(positions,positions[1:])]
    straight=b''.join(varint(v) for v in gaps)
    span=varint(b-a)
    if n==b-a+1:
        return header+b'\x00'
    alternatives=[b'\x01'+straight]
    if n>2:
        alternatives.append(b'\x02'+span+ef.encode(a+1,b,positions[1:-1]))
    return header+min(alternatives,key=len)


def get_points(r,limit,size):
    n=natural(r)
    a=natural(r)
    require(0<n<=limit and a<size,"wrong selected occurrence coordinates")
    if n==1:
        return (a,)
    kind=r.number(1)
    if kind==0:
        require(a+n<=size,"dense occurrence coordinates exceed source")
        return range(a,a+n)
    if kind==1:
        values=[a]
        for _ in range(n-1):
            values.append(values[-1]+natural(r)+1)
        require(values[-1]<size,"occurrences outside of covered source")
        return values
    require(kind==2 and n>2,"unknown selected coordinate format")
    b=a+natural(r)
    require(b<size and n<=b-a+1,"invalid subset span")
    _,lo,hi=ef.geometry(a+1,b,n-2)
    return (a,*ef.decode(a+1,b,n-2,r.take(lo+(hi+7)//8)),b)


def geometry(head,requests,positive,tags,counts,entries):
    keys,ranks=[],[]
    offset=0
    for tag in tags:
        if tag==0:
            offset+=next(counts)
        elif tag==1:
            keys.append(next(entries))
            ranks.append(offset)
            offset+=1
    require((not tags or offset==head.count) and all(a<b for a,b in zip(keys,keys[1:])),"wrong source tuple order")
    answers=native.answer_positions(head,requests,positive,keys,ranks)
    return {p for ans in answers for p in ans}


def compact(head,requests,packet):
    tag,proof,raw=packet
    positive=tag==b'BHposit1'
    require(positive or tag==b'BHquery1',"different sorted source program")
    tags=[]
    amounts=[]
    hidden=[]
    selected=[]
    leaf_hashes={}
    for item in proof:
        if type(item) is int:
            tags.append(2)
        else:
            tags.append(item[0])
            if item[0]==0:
                amounts.append(item[1])
                hidden.append(item[2])
            else:
                key=int.from_bytes(item[1],"big")
                selected.append((key,item[2]))
                leaf_hashes[item[2]]=item[3]
    groups=[(k,[p for _,p in ps]) for k,ps in groupby(selected,key=lambda x:x[0])]
    public=sorted({q[0] for q in requests})
    body=bytearray(varint(len(tags))+tags_wire(tags))
    for v in amounts:
        body.extend(varint(v-1))
    body.extend(varint(len(groups))+put_keys(Pool(public,{},{}),[k for k,_ in groups]))
    for _,points in groups:
        body.extend(put_points(points))
    wanted=geometry(head,requests,positive,tags,iter(amounts),iter(selected))
    guards=sorted(leaf_hashes.keys()-wanted)
    return [b'BHpack02' if positive else b'BHpack01',bytes(body),b''.join(hidden)+b''.join(leaf_hashes[p] for p in guards),raw]


def read_compact(head,requests,packet):
    plain,leaves=_expand(head,requests,packet)
    return native._read(head,requests,plain,leaves)


def reconstruct_compact(head,requests,packet):
    """Return the candidate root and its answers for authentication in a larger committed expression."""
    plain,leaves=_expand(head,requests,packet)
    return native._root_and_answers(head,requests,plain,leaves)


def _expand(head,requests,packet):
    require(type(packet) is list and len(packet)==4 and packet[0] in (b"BHpack01",b"BHpack02") and type(packet[3]) is list,
            "wrong compact historical window")
    positive=packet[0]==b"BHpack02"
    r=Reader(packet[1])
    length=natural(r)
    require(length<=(len(r.data)-r.at)*5 and (not length or length<=2*head.count-1),"excess source shape")
    tags=list(tags_read(r,length))
    amounts=[natural(r)+1 for d in tags if d==0]
    h=Reader(packet[2])
    hidden=[h.take(32) for _ in amounts]
    nk=natural(r)
    nl=tags.count(1)
    require(nk<=nl,"too many disclosed key groups")
    keys=get_keys(Pool(sorted({q[0] for q in requests}),{},{}),nk,r)
    require(keys==sorted(keys),"unsorted disclosed keys")
    entries=[]
    for key in keys:
        entries.extend((key,p) for p in get_points(r,nl-len(entries),head.size))
    require(len(entries)==nl,"missing selected positions")
    r.done()
    wanted=sorted(geometry(head,requests,positive,tags,iter(amounts),iter(entries)))
    raw=packet[3]
    require(len(wanted)==len(raw) and all(type(v) is bytes for v in raw),"incomplete authenticated body table")
    leaves={p:TreeHash.leaf(v) for p,v in zip(wanted,raw,strict=True)}
    for p in sorted({p for _,p in entries}-leaves.keys()):
        leaves[p]=h.take(32)
    h.done()
    proof=[]
    opaque=iter(zip(amounts,hidden,strict=True))
    named=iter(entries)
    for tag in tags:
        if tag==2:
            proof.append(2)
        elif tag==0:
            count,value=next(opaque)
            proof.append([0,count,value])
        else:
            key,pos=next(named)
            proof.append([1,key.to_bytes(32,"big"),pos,leaves[pos]])
    return [b'BHposit1' if positive else b'BHquery1',proof,raw],leaves
