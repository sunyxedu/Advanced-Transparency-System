"""Authenticate synchronizable suffixes of the actual variable-width CPGRPS01 source tape."""

from hashlib import sha256
from struct import pack
from bisect import bisect_left

from checkpoint_buffer import compact_ref
from ct_balance_log import route
from ct_semantic_index import key_bytes
from nested_postings import Ref
from packed_digit_runs import require
import raw_sha_opening as sha


TAG=b"CPGRPS01"
SINGLE=73
MANY=89


def encode_row(x):
    key,ref=x
    return key.to_bytes(32,"big")+compact_ref(ref)


def authentic_ref(data,multi,base,end):
    width=57 if multi else 41
    if len(data)!=width or data[0]!=int(multi):return None
    first=int.from_bytes(data[1:9],"big")
    last=int.from_bytes(data[9:17],"big") if multi else first
    n=int.from_bytes(data[17:25],"big") if multi else 1
    if not (base<=first<=last<end and 1<=n<=last-first+1 and (n==1)==(first==last)
            and (not multi or n>1)):return None
    return Ref(first,last,n,data[-32:])


def confirmed(base,end,groups,cut,suffix):
    """Every returned backward record is forced for every syntactically feasible hidden prefix."""
    length=cut+len(suffix)
    delta=length-12-SINGLE*groups
    require(type(groups)is int and 0<=groups<1<<32 and type(cut)is int and 0<=cut<length
            and cut%64==0 and 0<=delta<=16*groups and delta%16==0 and 0<=base<end<1<<64,
            "impossible length of original manifest rows")
    if cut==0:
        require(suffix[:12]==TAG+pack(">I",groups),"different genuine group header")
        at=12;out=[]
        for _ in range(groups):
            require(at+SINGLE<=length and suffix[at+32] in (0,1),"truncated original group")
            multi=bool(suffix[at+32]);size=MANY if multi else SINGLE
            ref=authentic_ref(suffix[at+32:at+size],multi,base,end)
            require(ref is not None,"invalid original history")
            out.append((int.from_bytes(suffix[at:at+32],"big"),ref))
            at+=size
        require(at==length,"extra bytes in original groups")
        require(len({key for key,_ in out})==len(out),"nonunique source routes")
        return out
    at=length;out=[]
    for i in range(groups,0,-1):
        if at<=cut:break
        options=[]
        for multi,width in ((False,SINGLE),(True,MANY)):
            begin=at-width
            m=begin-12-(i-1)*SINGLE
            if not (0<=m<=16*(i-1) and m%16==0):continue
            ref_at=begin+32
            # An unknown predecessor is never discarded for unavailable bytes.
            if ref_at<cut: options.append(None);continue
            ref=authentic_ref(suffix[ref_at-cut:at-cut],multi,base,end)
            if ref is None:continue
            if begin<cut:options.append(None);continue
            key=int.from_bytes(suffix[begin-cut:ref_at-cut],"big")
            options.append((begin,key,ref))
        require(options,"no feasible prior original boundary")
        if len(options)!=1 or options[0] is None:break
        at,key,ref=options[0];out.append((key,ref))
    out.reverse()
    require(len({k for k,_ in out})==len(out),"duplicate confirmed original routes")
    return out


def resolve(keys,guard,rows,groups):
    """An authenticated positive suffices for that name; absence needs a licensed literal lower guard."""
    by=dict(rows);out={k:by.get(route(k)) for k in keys}
    missing=[k for k in keys if out[k] is None]
    if len(rows)==groups:
        require(guard is None,"unused full-tape guard")
        return out
    if not missing:
        require(guard is None,"unused positive guard")
        return out
    limit=min(missing)
    public=any(k<=limit and out[k] is not None for k in keys)
    if public:
        require(guard is None,"redundant public lexical guard")
    else:
        require(key_bytes(guard) and guard<=limit and route(guard) in by,
                "hidden earlier literal might equal the requested name")
    return out


def open_tape(base,end,groups,block,cv,suffix,keys,guard):
    require(type(block)is int and block>=0 and type(suffix)is bytes and all(key_bytes(k) for k in keys),
            "invalid group suffix")
    if block:
        require(type(cv)is bytes and len(cv)==32,"unknown SHA continuation")
        committed=sha.segment(cv,block,suffix,final=True)
    else:
        require(cv is None,"arbitrary origin state")
        committed=sha256(suffix).digest()
    rows=confirmed(base,end,groups,block*64,suffix)
    return committed,resolve(keys,guard,rows,groups),len(rows)


class Tape:
    def __init__(self,base,end,entries,names):
        self.base,self.end=base,end
        self.entries=entries;self.names=names
        require(len(names)==len(entries) and names==sorted(set(names)) and
                all(route(k)==r for k,(r,_) in zip(names,entries,strict=True)),"different original literal ordering")
        self.ids={k:i for i,k in enumerate(names)}
        self.by_route={r:k for k,(r,_) in zip(names,entries,strict=True)}
        self.bytes=TAG+pack(">I",len(entries))+b"".join(encode_row(x) for x in entries)
        self.starts=[12]
        for x in entries:self.starts.append(self.starts[-1]+len(encode_row(x)))
        self.root=sha256(self.bytes).digest()
        self.states=[sha.IV]
        for begin in range(0,len(self.bytes)-63,64):
            self.states.append(sha.segment(self.states[-1],begin//64,self.bytes[begin:begin+64],final=False))

    def choice(self,keys,*,suffix):
        require(keys,"no active source need")
        ids=self.ids
        yes=[ids[k] for k in keys if k in ids]
        absent=[k for k in keys if k not in ids]
        wanted=list(yes)
        if absent:
            before=bisect_left(self.names,min(absent))-1
            if before<0:suffix=False
            else:wanted.append(before)
        maximum=self.starts[min(wanted)]//64 if suffix and wanted else 0
        # Both admissible predecessor records end at the same offset, and their
        # starts differ by 16 < the 32-byte route. Seeing a complete real row
        # therefore reveals the entire alternate Ref too. A locally ambiguous
        # row cannot become unique by exposing additional earlier partial blocks.
        for block in (maximum,0) if maximum else (0,):
            start=block*64;tail=self.bytes[start:];rows=confirmed(self.base,self.end,len(self.entries),start,tail)
            got={k for k,_ in rows}
            if any(route(self.names[i]) not in got for i in yes):continue
            guard=None
            if absent and len(rows)<len(self.entries) and not any(self.names[i]<=min(absent) for i in yes):
                possible=[self.by_route[h] for h in got if self.by_route[h]<=min(absent)]
                if not possible:continue
                guard=min(possible,key=lambda k:(len(k),k))
            cv=self.states[block] if block else None
            h,matches,confirmed_rows=open_tape(self.base,self.end,len(self.entries),block,cv,tail,keys,guard)
            require(h==self.root and all((matches[k] is not None)==(k in ids) for k in keys),"incorrect native suffix")
            # First *fully* serialized honest entry after the SHA cut. A receiver never
            # uses this untrusted physical framing to identify its authenticated rows.
            index=bisect_left(self.starts,start) if start else 0
            return block,cv,(self.bytes[start:self.starts[index]] if start else b""),index,guard,confirmed_rows
        raise ValueError("full original frame did not resolve")
