"""Open nested time ranges bottom-up, sending digests only for hidden subtrees and each original payload once."""

from io import BytesIO
from struct import unpack

import checkpoint_buffer as cb
import history_positions
from ct_cold_disclosure import TreeHash
import nested_postings as hist
import nested_terminal as terminal
from packed_digit_runs import require
import ordered_positions


def take(stream,n):
    v = stream.read(n)
    require(len(v) == n,"truncated history field")
    return v


def ref(stream):
    tag = take(stream,1)
    if tag == b"\0":
        point = int.from_bytes(take(stream,8),"big")
        value = hist.Ref(point,point,1,take(stream,32))
    else:
        require(tag == b"\1","invalid hidden history type")
        first,last,count = unpack(">QQQ",take(stream,24))
        require(count > 1,"noncanonical hidden singleton")
        value = hist.Ref(first,last,count,take(stream,32))
    value.encode()
    return value


def exact_ref(raw):
    require(type(raw) is bytes,"bad history encoding")
    stream = BytesIO(raw)
    v = ref(stream)
    require(not stream.read(1),"unused history descriptor")
    return v


def item_wire(v):
    if v is None:
        return None
    if v.inputs == 1:
        return cb.compact_ref(v.ref)
    return [v.inputs,v.height,cb.compact_ref(v.ref),v.root]


def item_from(wire):
    if wire is None:
        return None
    if type(wire) is bytes:
        return terminal.one(exact_ref(wire))
    require(type(wire) is list and len(wire) == 4 and type(wire[0]) is int and wire[0] > 1,"invalid terminal data")
    v = terminal.Item(wire[0],wire[1],exact_ref(wire[2]),wire[3])
    v.encode()
    return v


def packet(roots,low,high,tape,payloads,version=None):
    hidden, ops, positions = bytearray(),bytearray(),[]
    old, raw = iter(tape), iter(payloads)
    def node(r, root=False):
        if r.last < low or r.first >= high:
            require(not root,"disjoint explicit history root")
            ops.append(0)
            hidden.extend(cb.compact_ref(r))
        elif r.count == 1:
            if not root:
                ops.append(1)
            positions.append(r.first)
            data = next(raw,None)
            require(type(data) is bytes and next(old,None) == TreeHash.leaf(data),"wrong original history value")
        else:
            if not root:
                ops.append(2)
            pair = next(old,None)
            require(type(pair) is tuple and len(pair) == 2 and hist.join(*pair) == r,"wrong full-range history opening")
            for child in pair:
                node(child)
    for i in hist.selected(roots,low,high,False):
        node(roots[i],True)
    stop = object()
    require(next(raw,stop) is stop and next(old,stop) is stop,"unused original history inputs")
    require(version in (None,1,2),"unknown history packet version")
    if version != 2:
        basic = ordered_positions.encode(low,high,positions)
    if version != 1:
        local = history_positions.encode(roots,low,high,positions)
    if version is None:
        version = 2 if len(local)<len(basic) else 1
    out = bytearray(local if version==2 else basic)
    if ops:
        length=len(ops)
        while length >= 128:
            out.append(128 | (length & 127))
            length >>= 7
        out.append(length)
        packed=bytearray((len(ops)+3)//4)
        for i,op in enumerate(ops):
            packed[i//4] |= op << (2*(i%4))
        out.extend(packed)
        out.extend(hidden)
    return version,bytes(out)


def write(roots,low,high,tape,payloads):
    return packet(roots,low,high,tape,payloads,1)[1]


def read(roots,low,high,encoded,payloads,depth_limit,version=1):
    require(type(encoded) is bytes and type(payloads) is list and len(payloads) <= high-low,"invalid compact range")
    chosen = hist.selected(roots,low,high,False)
    stream,raw,results = BytesIO(encoded),iter(payloads),[]
    if version==1:
        _,lo_bytes,upper_bits = ordered_positions.geometry(low,high,len(payloads))
        ordinal_bits = take(stream,lo_bytes+(upper_bits+7)//8)
        positions = ordered_positions.decode(low,high,len(payloads),ordinal_bits)
    else:
        require(version==2,"unknown history packet version")
        positions = history_positions.decode(roots,low,high,len(payloads),stream)
    ordinals = iter(positions)
    size = 0
    if any(roots[i].count>1 for i in chosen):
        for shift in range(0,63,7):
            byte = take(stream,1)[0]
            size |= (byte & 127) << shift
            if byte < 128:
                require(shift==0 or byte>0,"noncanonical history operation count")
                break
        else:
            raise ValueError("excessive history operation count")
        require(2 <= size <= 4*len(encoded),"invalid history topology length")
    tags = take(stream,(size+3)//4)
    if size%4:
        require(tags[-1] >> (2*(size%4)) == 0,"nonzero topology padding")
    which = 0
    def leaf(p):
        value = next(raw,None)
        require(type(value) is bytes and low <= p < high,"unexpected original output")
        results.append((p,value))
        return hist.atom(p,TreeHash.leaf(value))
    def child(depth):
        require(depth <= depth_limit,"excessive authenticated history height")
        nonlocal which
        require(which < size,"missing history operation")
        tag = (tags[which//4] >> (2*(which%4))) & 3
        which += 1
        if tag == 0:
            r = ref(stream)
            require(r.last < low or r.first >= high,"a relevant history subtree is hidden")
            return r
        if tag == 1:
            p=next(ordinals,None)
            require(p is not None,"missing opened ordinal")
            return leaf(p)
        require(tag == 2,"invalid history operation")
        r = hist.join(child(depth+1),child(depth+1))
        require(r.last >= low and r.first < high,"noncanonical disjoint revealed subtree")
        return r
    for i in chosen:
        expected = roots[i]
        if expected.count == 1:
            require(next(ordinals,None) == expected.first,"wrong known singleton ordinal")
        got = leaf(expected.first) if expected.count == 1 else hist.join(child(1),child(1))
        require(got == expected,"history does not close to the certified root")
    stop = object()
    require(which == size and not stream.read(1) and next(raw,stop) is stop and next(ordinals,stop) is stop,
            "unused history proof or payload")
    return tuple(results)
