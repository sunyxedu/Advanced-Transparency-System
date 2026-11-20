"""Detached historical reads with shared child digests and bottom-up history openings for the same roots."""

from io import BytesIO
from struct import unpack
from types import SimpleNamespace

import cbor2
import bitmap_merkle as bm
import balanced_history as balanced
import repeat_directory as repeat
import repeat_directory_wire as repeat_wire
import checkpoint_buffer as cb
import checkpoint_routing as routed
import checkpoint_shared_cut as cut
import checkpoint_service as service
import compact_history_read as history
from ct_balance_log import route
from ct_cold_disclosure import TreeHash,visit
import deferred_terminal as bucket
import nested_binary_control as binary
import nested_routing as eager
from packed_digit_runs import require
from rfc_catalog_query import inclusion_root,verify_consistency
import single_posting_merkle as merkle
import terminal_bucket_log as trees
from vindex_history import digest,window


def digests(raw):
    require(type(raw) is bytes and len(raw)%32 == 0,"invalid packed digest list")
    return tuple(raw[i:i+32] for i in range(0,len(raw),32))


def key_suffix(k, anchor, bits):
    n = bits//8
    raw = k.to_bytes(32,"big")
    require(raw[:n] == anchor.to_bytes(32,"big")[:n],"key outside known prefix")
    return raw[n:]


def restore_key(raw, anchor, bits):
    n = bits//8
    require(type(raw) is bytes and len(raw) == 32-n,"invalid bucket key suffix")
    return int.from_bytes(anchor.to_bytes(32,"big")[:n]+raw,"big")


def row_wire(k,h,q,anchor,bits):
    return (b"\1" if k == q else b"\0"+key_suffix(k,anchor,bits))+cb.compact_ref(h)


def row_from(raw,q,anchor,bits):
    require(type(raw) is bytes and raw,"missing compact row")
    if raw[0] == 1:
        return q,history.exact_ref(raw[1:])
    require(raw[0] == 0,"bad compact key type")
    end = 1+32-bits//8
    return restore_key(raw[1:end],anchor,bits),history.exact_ref(raw[end:])


def local_wire(p,d,q,opened):
    n,bits = d.local.size,d.level*p.bits
    if n == 0:
        return None
    if n == 1:
        return row_wire(*d.local.body,q,d.start,bits)
    if opened is not None:
        return [row_wire(k,h,q,d.start,bits) for k,h in opened]
    return [n,d.local.tags,d.local.body]


def local_from(p,data,q,anchor,level,matched):
    bits = level*p.bits
    if data is None:
        return cb.EMPTY,()
    if type(data) is bytes:
        entries = [row_from(data,q,anchor,bits)]
    elif type(data) is list and data and type(data[0]) is int:
        require(len(data) == 3 and 2 <= data[0] < p.layout.capacity and digest(data[2]),"bad opaque literal")
        state = cb.Literal(*data)
        require(not matched or not cb.possible(p,state,q),"unopened candidate literal")
        return state,()
    else:
        require(type(data) is list and 2 <= len(data) < p.layout.capacity and matched,"bad explicit literal")
        entries = [row_from(s,q,anchor,bits) for s in data]
    require((anchor==0 if level==0 else all(p.prefix(k,level)==anchor for k,_ in entries)),
            "literal key outside its page")
    state = cb.literal(p,entries)
    return state,tuple(v for k,v in entries if matched and k == q)


def bucket_wire(p,v,q,prefix_bits):
    s, proof = v.state,v.proof
    base = None
    if s.base.size:
        if proof.base is None:
            evidence = s.base.root
        else:
            rows = [[None if k == q else key_suffix(k,q,prefix_bits)+h for k,h in part] for part in proof.base.rows]
            evidence = [rows,b"".join(proof.base.siblings)]
        base = [s.base.size,s.base.tags.to_bytes((s.base.size*p.tag_bits+7)//8,"big"),evidence]
    tail = None
    if s.tail.size:
        tail = ([0,s.tail.size,s.tail.mask,s.tail.root] if proof.fragments is None else
                [1,[[row_wire(k,h,q,q,prefix_bits) for k,h in part] for part in proof.fragments]])
    return [0,base,history.item_wire(proof.item),tail]


def bucket_from(p,entry,q,prefix_bits):
    require(len(entry) == 4,"invalid terminal frame")
    _,base_wire,item_wire,tail_wire = entry
    item = history.item_from(item_wire)
    heads, hit = [], None
    base = bucket.EMPTY_BASE
    if base_wire is not None:
        require(type(base_wire) is list and len(base_wire)==3,"bad static header")
        n,tagbytes,proof = base_wire
        require(type(n) is int and 0 < n <= p.capacity and type(tagbytes) is bytes
                and len(tagbytes) == (n*p.tag_bits+7)//8,"bad static sizes")
        tags = int.from_bytes(tagbytes,"big")
        ranks = bucket.candidate_blocks(p,bucket.Base(n,tags,b""),q)
        if not ranks:
            require(digest(proof),"expected opaque base root")
            base = bucket.Base(n,tags,proof)
        else:
            require(type(proof) is list and len(proof)==2 and type(proof[0]) is list
                    and len(proof[0]) == len(ranks),"missing static blocks")
            visible,hidden = iter(proof[0]),iter(digests(proof[1]))
            def outside(_s,_n):
                h=next(hidden,None)
                require(digest(h),"short static boundary")
                return h
            def inside(i):
                nonlocal hit
                raw = next(visible)
                require(type(raw) is list and len(raw)==min(p.chunk,n-i*p.chunk),"incorrect static block size")
                values = []
                for j,part in enumerate(raw):
                    if part is None:
                        require(item is not None and hit is None,"unbound repeated static hit")
                        k,h = q,bucket.head_hash(item)
                        hit = h
                    else:
                        require(type(part) is bytes and len(part)>=32,"invalid foreign static value")
                        k,h = restore_key(part[:-32],q,prefix_bits),part[-32:]
                        require(k != q,"foreign value hides requested key")
                    require(k & p.tag_mask == (tags >> ((i*p.chunk+j)*p.tag_bits)) & p.tag_mask,
                            "base tag disagrees with opened key")
                    values.append((k,h))
                return bucket.block(p,values)
            root = visit((n+p.chunk-1)//p.chunk,[(i,i+1) for i in ranks],outside,inside,TreeHash.join)
            stop=object()
            require(next(hidden,stop) is stop,"extra static boundary")
            base = bucket.Base(n,tags,root)
    require((item is None) == (hit is None),"unexpected base history")
    if item is not None:
        heads.append(item.ref)
    tail=bucket.EMPTY_TAIL
    if tail_wire is not None:
        require(type(tail_wire) is list and tail_wire,"bad pending terminal opening")
        if tail_wire[0] == 0:
            require(len(tail_wire)==4 and 0 < tail_wire[1] < p.capacity and
                    not tail_wire[2] & (1 << (q & 63)),"opaque matching terminal tail")
            tail=bucket.Tail(*tail_wire[1:])
        else:
            require(tail_wire[0]==1 and len(tail_wire)==2 and type(tail_wire[1]) is list
                    and 0<len(tail_wire[1])<p.capacity,"bad terminal fragments")
            for group in tail_wire[1]:
                require(type(group) is list and 0 < len(group) < p.capacity-tail.size,"bad pending fragment width")
                rows = [row_from(s,q,q,prefix_bits) for s in group]
                tail = bucket.extend(p,tail,rows)
                heads.extend(h for k,h in rows if k==q)
            require(tail.mask & (1 << (q & 63)),"unused terminal fragment expansion")
    return bucket.State(base,tail).seal(p),tuple(heads)


def balanced_local_wire(p,q,frame):
    if not isinstance(p,repeat.Profile):
        desc=SimpleNamespace(level=0,start=0,local=frame.state)
        return local_wire(p,desc,q,frame.local)
    fields=[repeat_wire.header(p,frame.state)]
    opening=frame.local
    if opening is not None:
        require(type(opening) is repeat.FirstRow,"missing direct local point")
        fields.extend([row_wire(opening.key,opening.head,q,0,0),b"".join(opening.siblings)])
        if opening.directory is not None:
            pages,term=opening.directory
            fields.append(directory_wire(p.child,9,q,balanced.Lookup(pages,term,())))
    return fields


def balanced_local_from(p,q,data):
    if not isinstance(p,repeat.Profile):
        return local_from(p,data,q,0,0,True)
    require(type(data) is list and 1<=len(data)<=4,"bad recursive query page")
    state=repeat_wire.unheader(p,data[0])
    slot=repeat.lane(p,state,q)
    if slot is None:
        require(len(data)==1,"unused first row")
        return state,()
    repeated=bool(state.repeated & (1<<slot))
    require(len(data)==3+repeated,"incomplete recursive query")
    key,head=row_from(data[1],q,0,0)
    heads=p.verify_first(state,slot,q,key,head,digests(data[2]))
    if repeated:
        heads+=directory_roots(p.child,9,q,state.directory,data[3])
    return state,heads


def directory_wire(p,mode,q,proof):
    if mode in (7,9):
        frames=[]
        for f in proof.pages:
            frames.append([f.n,f.index,None if f.index==0 else p.word(f.low),
                           None if f.index+1==f.n else p.word(f.high),balanced_local_wire(p,q,f),b"".join(f.path)])
        if proof.terminal is not None:
            state,opening=proof.terminal
            frames.append(bucket_wire(p.bucket,SimpleNamespace(state=state,proof=opening),q,0))
        return frames
    if mode == 4:
        path = proof.path
        if path.occupant is None:
            return []
        branches = [bytes([b])+h for b,h in path.siblings]
        if path.occupant == q:
            return [history.item_wire(proof.terminal),b"".join(branches)]
        return [path.occupant.to_bytes(32,"big"),path.head.encode()[1:],b"".join(branches)]
    require(mode in (5,6),"unsupported compact query profile")
    frames, first = [],0
    for v in proof.path:
        if type(v) is trees.BucketVisit:
            frames.append(bucket_wire(p.bucket,v,q,first*p.bits))
            break
        d = v.descriptor
        same = p.prefix(q,d.level) == d.start
        fields = [1 if same else 2,d.level]
        if not same:
            n = d.level*p.bits
            fields.append(routed.packed(d.start >> (256-n),n))
        if p.direct:
            if same:
                other = 1-p.slot(q,d.level)
                fields.append(d.children[32*other:32*other+32])
            else:
                fields.append(d.children)
        else:
            fields.extend([d.mask,local_wire(p,d,q,v.lane)])
            if same and d.mask & (1 << p.slot(q,d.level)):
                fields.append(b"".join(v.siblings))
            elif d.mask:
                fields.append(d.children)
        frames.append(fields)
        first = d.level+1
    return frames


def directory_roots(p,mode,q,expected,wire):
    require(type(wire) is list,"bad compact directory")
    if mode in (7,9):
        if not wire:
            require(expected==balanced.EMPTY,"missing balanced root")
            return ()
        require(len(wire)<=257,"balanced path too deep")
        heads,stack=[],[]
        lo,hi=0,p.limit
        for frame in wire[:-1]:
            require(type(frame) is list and len(frame)==6,"invalid balanced child frame")
            n,i,l,h,raw_local,path=frame
            require(type(n) is int and type(i) is int and 2<=n<=p.arity and 0<=i<n
                    and (l is None)==(i==0) and (h is None)==(i+1==n),"wrong balanced edge index")
            require((l is None or type(l) is bytes and len(l)==p.word_bytes)
                    and (h is None or type(h) is bytes and len(h)==p.word_bytes),"bad full-key separator width")
            left=lo if l is None else int.from_bytes(l,"big")
            right=hi if h is None else int.from_bytes(h,"big")
            require(lo<=left<=q<right<=hi,"lookup outside its verified separators")
            local,items=balanced_local_from(p,q,raw_local)
            heads.append(items)
            stack.append((n,i,left,right,local,digests(path)))
            lo,hi=left,right
        require(type(wire[-1]) is list and wire[-1] and wire[-1][0]==0,"missing balanced terminal opening")
        child,items=bucket_from(p.bucket,wire[-1],q,0)
        heads.append(items)
        for rank,(n,i,left,right,local,path) in enumerate(reversed(stack),1):
            edges=inclusion_root(n,i,p.edge(i,left,right,child),path)
            child=p.page(rank,n,local,edges)
        require(child==expected,"unbound balanced directory")
        return tuple(h for part in reversed(heads) for h in part)
    if mode == 4:
        if not wire:
            require(expected == merkle.EMPTY,"missing binary path")
            return ()
        require(len(wire) in (2,3) and type(wire[-1]) is bytes and len(wire[-1])%33==0,"bad binary path")
        path = tuple((wire[-1][i],wire[-1][i+1:i+33]) for i in range(0,len(wire[-1]),33))
        if len(wire)==2:
            item = history.item_from(wire[0])
            require(item is not None,"missing true binary history")
            head = binary.head(item)
            require(merkle.Path(q,head,path).open(expected,q) == head,"unbound binary match")
            return (item.ref,)
        require(type(wire[0]) is bytes and len(wire[0])==32 and type(wire[1]) is bytes and len(wire[1])==48,
                "bad binary exclusion")
        k = int.from_bytes(wire[0],"big")
        head = merkle.Head(*unpack(">QQ",wire[1][:16]),wire[1][16:])
        require(k != q and merkle.Path(k,head,path).open(expected,q) is None,"unbound binary exclusion")
        return ()
    require(mode in (5,6) and len(wire)<=p.depth+1,"invalid compact upper path")
    first, stack, heads, node, done = 0,[],[],None,False
    for frame in wire:
        require(type(frame) is list and frame and not done,"unreachable compact frame")
        if frame[0]==0:
            node, part = bucket_from(p.bucket,frame,q,first*p.bits)
            heads.append(part)
            done=True
            continue
        require(frame[0] in (1,2) and len(frame)>=3,"bad spatial frame")
        same, level = frame[0]==1,frame[1]
        require(type(level) is int and first <= level < p.depth,"wrong spatial level")
        parts = iter(frame[2:])
        if same:
            anchor = p.prefix(q,level)
        else:
            bits = level*p.bits
            val = next(parts,None)
            require(type(val) is bytes and len(val)==(bits+7)//8 and int.from_bytes(val,"big") < 1 << bits,
                    "bad divergent prefix")
            anchor = int.from_bytes(val,"big") << (256-bits)
            require(anchor != p.prefix(q,level) and p.prefix(anchor,first) == p.prefix(q,first),"wrong divergent page")
        s = p.slot(q,level)
        if p.direct:
            v = next(parts,None)
            require(type(v) is bytes and len(v)==(32 if same else 64),"bad direct sibling")
            stack.append((level,anchor,cb.EMPTY,3,s,same,v))
            done=not same
        else:
            mask = next(parts,None)
            require(type(mask) is int and 0 <= mask < 1 << p.arity,"invalid spatial bitmap")
            local, found = local_from(p,next(parts),q,anchor,level,same)
            heads.append(found)
            follows = same and bool(mask & (1 << s))
            v = next(parts,None) if mask else bm.EMPTY
            if follows:
                v = digests(v)
            else:
                require(digest(v),"missing opaque child vector")
            stack.append((level,anchor,local,mask,s,follows,v))
            done=not follows
        stop=object()
        require(next(parts,stop) is stop,"unused spatial values")
        first = level+1
    require(done or not wire,"truncated compact path")
    for level,anchor,local,mask,s,follows,v in reversed(stack):
        if follows:
            require(digest(node),"missing open child")
            children = (node+v if s==0 else v+node) if p.direct else cut.assembled(mask,1<<s,{s:node},v)
        else:
            require(node is None,"unused child root")
            children = v
        node = p.seal(routed.Page(level,anchor,local,mask,children))
    require((eager.NIL if node is None else node) == expected,"compact path does not open the directory")
    return tuple(h for part in reversed(heads) for h in part)


def encode(archive,pin,key,low,high,latest,*,version=None):
    evidence = archive.evidence(pin,key,low,high,latest)
    claimed = None
    left = low
    if latest:
        rows = service.indexed(archive.p,archive.mode,archive.state,key,low,high,True,evidence.index)
        if rows:
            claimed = left = rows[0][0]
        evidence = archive.evidence(pin,key,left,high,False)
    q = route(key)
    path = directory_wire(archive.p,archive.mode,q,evidence.index)
    roots = directory_roots(archive.p,archive.mode,q,archive.state.mapping,path)
    version,proof = history.packet(roots,left,high,evidence.index.history,evidence.payloads,version)
    magic = b"CPQUERY1" if version==1 else b"CPQUERY2"
    return cbor2.dumps([magic,b"".join(evidence.consistency),claimed,path,proof,evidence.payloads],canonical=True)


def read(p,mode,state,pin,original,key,low,high,latest,packet):
    window(0,pin,low,high,latest)
    require(type(packet) is bytes and pin<=state.size,"invalid compact query bounds")
    stream=BytesIO(packet)
    data=cbor2.load(stream)
    require(not stream.read(1) and type(data) is list and len(data)==6 and data[0] in (b"CPQUERY1",b"CPQUERY2"),
            "unknown compact response")
    _,bridge,claimed,path,proof,raw=data
    verify_consistency(pin,state.size,original,state.raw,digests(bridge))
    require(claimed is None or latest and type(claimed) is int and low<=claimed<high,"bad latest ordinal")
    roots=directory_roots(p,mode,route(key),state.mapping,path)
    route_depth = (6*(1+len(path))+128+2*state.size.bit_length() if mode==9
                   else 4*(1+len(path)) if mode==7
                   else 0 if mode==4 or p.direct else 4*(p.depth+1))
    results=history.read(roots,low if claimed is None else claimed,high,proof,raw,
                         4*(1+state.size.bit_length())+route_depth+32,1 if data[0]==b"CPQUERY1" else 2)
    if latest:
        require((not results if claimed is None else len(results)==1 and results[0][0]==claimed),
                "incomplete latest opening")
    return results
