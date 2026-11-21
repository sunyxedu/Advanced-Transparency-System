"""Compact detached original-time queries using the author's Merkle Square verifier."""

from base64 import b64decode,b64encode
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
from struct import unpack

import cbor2

from check_merkle_square_source import native
import compact_checkpoint_query as cold
import compact_history_read as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import key_bytes
import nested_postings as history
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from vindex_history import window


# Ordered fields in the original Go types. Packed prefixes have one leading sentinel bit.
COPATH={"PartialPrefix":"p","OtherChildHash":"b"}
MEM={"LeafPartialPrefix":"p","CopathNodes":[COPATH]}
NON={"EndNodeHash":"b","EndNodePartialPrefix":"p","CopathNodes":[COPATH]}
PROOF={"MembershipProofs":[MEM],"NonMemberShipProofs":[NON],"OtherHashes":[{"Hash":"b","Pos":"u"}],
       "ChildHashes":"hashes","LeafHash":{"NodeContentHash":"b","Prefix":"p"},"MemProofIndeces":["u"]}
FIELDS={"Prior":{"Roots":"hashes","Size":"u"},"Extension":{"Siblings":"siblings","PrefixHashes":"hashes"},
        "Proof":PROOF,"Hits":[{"Pos":"u","Value":"b"}]}


def _convert(spec,v,packing):
    if v is None: return None
    if isinstance(spec,dict):
        if packing:
            require(type(v) is dict and set(v)==set(spec),"unexpected reference proof structure")
            return [_convert(s,v[k],True) for k,s in spec.items()]
        require(type(v) is list and len(v)==len(spec),"incorrect reference structure width")
        return {k:_convert(s,x,False) for (k,s),x in zip(spec.items(),v,strict=True)}
    if isinstance(spec,list):
        require(type(v) is list,"invalid proof array")
        return [_convert(spec[0],x,packing) for x in v]
    if spec=="u":
        require(type(v) is int and 0<=v<1<<32,"invalid reference ordinal")
        return v
    if spec in ("hashes","siblings"):
        if packing:
            values=[_convert("b",x["Hash"] if spec=="siblings" else x,True) for x in v]
            return b"".join(values) if all(type(h) is bytes and len(h)==32 for h in values) else values
        if type(v) is bytes:
            require(len(v)%32==0,"truncated reference digests")
            v=[v[i:i+32] for i in range(0,len(v),32)]
        require(type(v) is list,"invalid hash array")
        values=[_convert("b",x,False) for x in v]
        return [{"Hash":x} for x in values] if spec=="siblings" else values
    if packing:
        b=b64decode(v,validate=True)
        if spec=="b": return b
        require(spec=="p" and len(b)<=256 and all(x<2 for x in b),"invalid prefix bits")
        n=1
        for bit in b: n=(n<<1)|bit
        return n.to_bytes((len(b)+8)//8,"big")
    require(type(v) is bytes,"invalid byte field")
    if spec=="p":
        require(1<=len(v)<=33 and v[0]!=0,"invalid prefix sentinel")
        n=int.from_bytes(v,"big")
        length=n.bit_length()-1
        require(length<=256,"overlong reference prefix")
        v=bytes((n>>b)&1 for b in reversed(range(length)))
    else:
        require(spec=="b","unknown reference field")
    return b64encode(v).decode()


def pack_native(packet):
    require(type(packet) is dict and set(packet)<=set(FIELDS),"unexpected reference packet field")
    mask=sum(1<<i for i,k in enumerate(FIELDS) if k in packet)
    return cbor2.dumps([mask,*[_convert(FIELDS[k],packet[k],True) for k in FIELDS if k in packet]],canonical=True)


def unpack_native(raw):
    require(type(raw) is bytes,"invalid packed reference")
    s=BytesIO(raw)
    arr=cbor2.load(s)
    require(not s.read(1) and type(arr) is list and arr and type(arr[0]) is int and 0<=arr[0]<16
            and len(arr)==arr[0].bit_count()+1,"invalid packed reference field mask")
    vals=iter(arr[1:])
    return {k:_convert(FIELDS[k],next(vals),False) for i,k in enumerate(FIELDS) if arr[0]&(1<<i)}


def bound_path(reference,i,j):
    first=[i] if i==j else [i,j]
    siblings=[]
    cut=reference.tree.at(len(reference.ends))
    visit(cut.n,[(x,x+1) for x in first],lambda a,n:siblings.append(cut.subroot(a,n)),lambda _:None,lambda *_:None)
    return [i,j,b"".join(reference.boundaries[x] for x in first),b"".join(siblings)]


def boundaries(count,root,data,lo,hi):
    require(type(data) is list and len(data)==4,"missing original-normalized offset proof")
    i,j,values,path=data
    require(type(i) is int and type(j) is int and 0<=i<=j<count and type(values) is bytes
            and len(values)==24*(1+(i!=j)),"bad offset endpoints")
    first=[i] if i==j else [i,j]
    opened={x:values[k*24:k*24+24] for k,x in enumerate(first)}
    rest=iter(cold.digests(path))
    def outside(*_):
        h=next(rest,None);require(h is not None,"missing offset tree sibling");return h
    got=visit(count,[(x,x+1) for x in first],outside,lambda x:TreeHash.leaf(opened[x]),TreeHash.join)
    require(got==root and next(rest,None) is None,"invalid offset root")
    a,stop,x,_=unpack(">QQII",opened[i])
    start,b,_,y=unpack(">QQII",opened[j])
    require(a<=lo<stop and start<hi<=b and x<=y,"wrong original bounds for normalized request")
    return a,b,x,y


class Verifier:
    def __init__(self,binary,public):
        self.binary=binary
        require(type(public) is bytes and len(public)>=121 and public[:8] in
                (b"MSQLIVE1",b"MSQROOT1",b"MSQROOT2",b"MSQROOT3",b"MSQROOT4") and public[40] in (1,2),
                "invalid pinned reference journal")
        self.size=int.from_bytes(public[41:49],"big");self.raw=public[49:81]
        self.epochs=int.from_bytes(public[81:85],"big");self.offsets=public[85:117]
        n=int.from_bytes(public[117:121],"big")
        require(0<self.epochs<=self.size and len(public)==121+32*n.bit_count(),"invalid reference state")
        self.trusted=dict(Size=n,Roots=[b64encode(h).decode() for h in cold.digests(public[121:])])
        self.verified=set()

    def token(self,q,packet):
        return (q["Low"],q["High"],q["Key"],q["NormLow"],q["NormHigh"],sha256(packet).digest())

    def authenticate(self,queries,packets):
        require(len(queries)==len(packets),"missing normalized proof")
        if not queries: return
        original=[unpack_native(b) for b in packets]
        require(native(self.binary,[],queries,self.trusted,packets=original)==len(queries),"normalized proof rejected")
        self.verified.update(self.token(q,b) for q,b in zip(queries,packets,strict=True))

    def read(self,pin,original,key,lo,hi,latest,packet):
        window(0,pin,lo,hi,latest)
        require(key_bytes(key) and pin<=self.size and type(packet) is bytes,"invalid original reference query")
        s=BytesIO(packet);data=cbor2.load(s)
        require(not s.read(1) and type(data) is list and len(data)==8 and data[0]==b"MSQCOLD1","bad cold reference frame")
        _,bridge,claim,offsets,body,v,proof,raw=data
        verify_consistency(pin,self.size,original,self.raw,cold.digests(bridge))
        require(claim is None or latest and type(claim) is int and lo<=claim<hi,"invalid claimed latest position")
        start=lo if claim is None else claim
        roots=[]
        if start<hi:
            a,b,x,y=boundaries(self.epochs,self.offsets,offsets,start,hi)
            probe=dict(Low=a,High=b,Key=b64encode(route(key).to_bytes(32,"big")).decode(),NormLow=x,NormHigh=y,Kind="complete")
            require(type(body) is bytes,"missing normalized lookup")
            if self.token(probe,body) not in self.verified:
                self.authenticate([probe],[body])
            for e in unpack_native(body).get("Hits",[]):
                roots.append(compact.exact_ref(b64decode(e["Value"],validate=True)))
        else:
            require(offsets is None and body is None,"unused normalized lookup")
        got=compact.read(tuple(roots),start,hi,proof,raw,2*self.size.bit_length()+4,v)
        if latest:
            require((not got if claim is None else len(got)==1 and got[0][0]==claim),"incomplete original latest result")
        return got


def encode(reference,tree,pin,key,lo,hi,latest,claim,normalized,raw):
    start=lo if claim is None else claim
    bounds=None
    nodes=[]
    if start<hi:
        i,j=bisect_right(reference.ends,start),bisect_right(reference.ends,hi-1)
        bounds=bound_path(reference,i,j)
        for e in unpack_native(normalized).get("Hits",[]):
            k,n=reference.entries[e["Pos"]]
            require(k==route(key) and n.ref==compact.exact_ref(b64decode(e["Value"],validate=True)),"wrong archived history handle")
            nodes.append(n)
    tape=history.prove(nodes,start,hi,False)
    refs=tuple(n.ref for n in nodes)
    payload=tuple(raw[i] for i,_ in history.read(refs,start,hi,False,tape))
    version,proof=compact.packet(refs,start,hi,tape,payload)
    bridge=b"".join(consistency_path(tree.at(reference.ends[-1]),pin))
    return cbor2.dumps([b"MSQCOLD1",bridge,claim,bounds,normalized,version,proof,payload],canonical=True)
