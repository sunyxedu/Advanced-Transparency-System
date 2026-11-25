"""Noninteractive evidence against an explicit signed semantic catalogue claim."""

from dataclasses import dataclass
from hashlib import sha256

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from external_prefix_caps import decode,encode
from monotone_graph import Reader
from ordered_catalog_receipt import EMPTY, verify_query
from ordered_catalog_splice import coord_bytes,leaf,parent
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_history import verify_raw_records


HEAD=b'ATS-sort-head-v1\0'
PAIR=b'ATS-sort-children-v1\0'


def sha(data):
    return sha256(data).digest()


def native_preimage(h):
    return HEAD+varint(h.n)+varint(h.height)+coord_bytes(h.lo)+(coord_bytes(h.hi) if h.n>1 else b'')+h.body


def parse_native(raw):
    r=Reader(raw)
    require(r.take(len(HEAD))==HEAD,'different native hash domain')
    n,h=natural(r),natural(r)
    def coord():
        return r.take(natural(r)),r.number(8)
    lo=coord()
    hi=coord() if n>1 else lo
    body=r.take(32)
    r.done()
    require(n>0 and (n-1).bit_length()<=h<n and (n==1 or lo<hi),'malformed authenticated header')
    return n,h,lo,hi,body


def opening(tree,directions):
    trail=[]
    for side in directions:
        require(side in (0,1) and tree.left is not None and tree.right is not None,'missing true branch')
        sib,child=(tree.right,tree.left) if side==0 else (tree.left,tree.right)
        trail.append((side,native_preimage(tree.head)[:-32],sib.head.digest))
        tree=child
    return [native_preimage(tree.head),trail]


def authenticate_preimage(pin,path):
    data,trail=path
    require(type(data) is bytes and len(pin)==32,'bad submitted native preimage')
    node=sha(data)
    for side,prefix,sibling in reversed(trail):
        require(type(side) is int and side in (0,1) and type(prefix) is bytes and type(sibling) is bytes and
                len(sibling)==32,'bad opening edge')
        children=node+sibling if side==0 else sibling+node
        parent=prefix+sha(PAIR+children)
        # A native data leaf cannot be traversed as though its raw digest were a child pair.
        require(parse_native(parent)[0]>1,'purported ancestor is not a genuine internal header')
        node=sha(parent)
    require(node==pin,'evidence does not open the actual signed target')
    return data, bool(trail)


@dataclass(frozen=True)
class Scope:
    identity: bytes
    old_raw: int
    old_root: bytes
    old_peaks: tuple
    new_raw: int
    new_root: bytes
    new_peaks: tuple
    expected_count: int
    height_limit: int

    def token(self):
        return sha(encode([b'FCsrc001',self.identity,self.old_raw,self.old_root,self.old_peaks,
                           self.new_raw,self.new_root,self.new_peaks,self.expected_count,self.height_limit]))

    def pins(self,p):
        require(type(p) is int and 0<=p<self.new_raw,'source position outside claimed transition')
        if p<self.old_raw:
            return self.old_peaks,self.old_raw,self.old_root
        return self.new_peaks,self.new_raw,self.new_root


def message(scope,root,*,count=None):
    require(type(root) is bytes and len(root)==32,'bad proposed directory')
    return encode([b'FCclaim1',scope.token(),scope.expected_count if count is None else count,root])


def signed_assertion(pub,scope,msg,sig):
    require(Ed25519().verify(pub,msg,sig),'unattributed catalogue assertion')
    tag,ctx,n,root=decode(msg)
    require(tag==b'FCclaim1' and ctx==scope.token() and type(n) is int and 0<=n<1<<64 and
            type(root) is bytes and len(root)==32,'different licensed source, epoch or relation')
    return n,root


def structural(root,claim_n,cap,packet):
    path,children=packet
    data,nonroot=authenticate_preimage(root,path)
    try:
        n,h,lo,hi,body=parse_native(data)
    except ValueError:
        require(children is None,'unneeded child assertions for an invalid actual header')
        return 'invalid-header'
    if not nonroot and (n!=claim_n or h>cap):
        require(children is None,'unneeded child assertions for an invalid root bound')
        return 'root-count' if n!=claim_n else 'height-cap'
    require(n>1 and isinstance(children,(list,tuple)) and len(children)==2,'no local contradiction')
    l,r=children
    require(body==sha(PAIR+sha(l)+sha(r)),'unsigned or unrelated child pair')
    try:
        ln,lh,lmin,lmax,_=parse_native(l)
        rn,rh,rmin,rmax,_=parse_native(r)
    except ValueError:
        return 'invalid-committed-child'
    require((n,h,lo,hi)!=(ln+rn,1+max(lh,rh),lmin,rmax) or lmax>=rmin,'the authenticated local relation holds')
    return 'order' if lmax>=rmin else 'summary'


def authorized_row(scope,key,p,source_no,cut):
    candidates,_,_=scope.pins(p)
    require(type(source_no) is int and 0<=source_no<len(candidates),'wrong genuine source peak')
    rows=verify_query([candidates[source_no]],key,p,p+1,cut)
    require(len(rows)==1,'missing independently authorized occurrence')
    return rows


def judge(pub,scope,msg,sig,packet):
    claimed,root=signed_assertion(pub,scope,msg,sig)
    kind,proof=decode(packet)
    if kind=='declared-count':
        require(proof is None and claimed!=scope.expected_count,'claimed cardinality matches source')
        return 'declared-count'
    if kind=='empty-marker':
        require(proof is None and (claimed==0)!=(root==EMPTY),'correctly typed empty endpoint')
        return 'inconsistent-empty-marker'
    if kind=='structural':
        return structural(root,claimed,scope.height_limit,proof)
    if kind=='equivocation':
        require(isinstance(proof,list) and len(proof)==2,'missing other signed statement')
        other=signed_assertion(pub,scope,*proof)
        require((claimed,root)!=other,'same signed assertion')
        # The registered namespace permits one committed root per scope token.
        return 'two-incompatible-issuer-commitments'
    require(claimed==scope.expected_count,'use the signed cardinality contradiction')
    if kind=='saturated-pair':
        path,facts=proof
        data,_=authenticate_preimage(root,path)
        n,h,lo,hi,_=parse_native(data)
        require((n,h)==(2,1) and len(facts)==2,'target is not a two-row subtree')
        rows=[]
        for bound,(key,p,idx,cut) in zip((lo,hi),facts,strict=True):
            require((key,p)==bound,'the genuine row does not match the signed extremum')
            value=authorized_row(scope,key,p,idx,cut)[0][1]
            rows.append(leaf(key,p,value))
        require(parent(*rows).head.digest!=sha(data),'both authentic rows produce the signed commitment')
        return 'incompatible-two-row-commitment'
    if kind=='outside':
        key,p,new=proof
        require(type(p) is int and scope.new_raw<=p<1<<64 and
                bool(verify_query([root],key,p,p+1,new)),'no committed out-of-scope occurrence')
        return 'out-of-scope-row'
    require(kind in ('source-row','extra-row'),'unsupported evidence')
    key,p,source_no,source_cut,proposed_cut,raw=proof
    require(type(key) is bytes and type(p) is int and 0<=p<(1<<64)-1,'bad occurrence coordinate')
    candidates,raw_end,raw_pin=scope.pins(p)
    new=verify_query([root],key,p,p+1,proposed_cut)
    if kind=='extra-row':
        require(source_no is None and raw is None and len(new)==1,'no candidate extra occurrence')
        old=verify_query(candidates,key,p,p+1,source_cut)
        require(not old,'coordinate already occurs in the authoritative prefix')
        return 'unauthorized-coordinate'
    old=authorized_row(scope,key,p,source_no,source_cut)
    require(new!=old,'no disagreement with an authorized occurrence')
    if raw is not None:
        body,siblings=raw
        require(type(siblings) is bytes and not len(siblings)%32 and TreeHash.leaf(body)==old[0][1],
                'unrelated raw source bytes')
        verify_raw_records(raw_end,raw_pin,(p,),(body,),tuple(siblings[i:i+32] for i in range(0,len(siblings),32)))
    return 'excluded-authorized-coordinate' if not new else 'changed-authorized-payload'
