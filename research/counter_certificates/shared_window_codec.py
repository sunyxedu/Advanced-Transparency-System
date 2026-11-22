"""Common optional subobject sharing and lossless transport for matched original query sessions."""

from struct import pack, unpack

import cbor2
import zstandard

import external_prefix_caps as caps
from packed_digit_runs import require


def header_size(n):
    return 1 if n < 24 else 2 if n < 256 else 3 if n < 65536 else 5 if n < 1 << 32 else 9


def shared(value):
    ids, nodes, references = {}, [], []
    def intern(v):
        if type(v) in (list,tuple):
            key = (list,tuple(intern(x) for x in v))
        else:
            require(v is None or type(v) in (bool,int,bytes,str), "unsupported native session value")
            key = (type(v),v)
        found = ids.get(key)
        if found is not None:
            return found
        i = ids[key] = len(nodes)
        nodes.append(key)
        references.append(0)
        if key[0] is list:
            for child in key[1]:
                references[child] += 1
        return i
    root = intern(value)
    defs, forms, sizes = [], [], []
    for i,(kind,v) in enumerate(nodes):
        if kind is list:
            body = [forms[j] for j in v]
            size = header_size(len(v)) + sum(sizes[j] for j in v)
        else:
            body = cbor2.CBORTag(60001,-1-v) if kind is int and v<0 else v
            size = len(caps.encode(body))
        ref = -1-len(defs)
        pointer = header_size(len(defs))
        if references[i]>1 and size*(references[i]-1) > pointer*references[i]:
            defs.append(body)
            forms.append(ref)
            sizes.append(pointer)
        else:
            forms.append(body)
            sizes.append(size)
    return caps.encode([defs,forms[root]])


def restore(data, limit):
    definitions, root = caps.decode(data)
    require(type(definitions) is list, "missing shared object table")
    values, weights = [], []
    def decode(v):
        if type(v) is int and v<0:
            i = -1-v
            require(i < len(values), "forward or cyclic native reference")
            return values[i],weights[i]
        if type(v) is list:
            result, weight = [], header_size(len(v))
            for part in v:
                t,s = decode(part)
                result.append(t)
                weight += s
                require(weight <= limit, "expanded query session too large")
            return result,weight
        if type(v) is cbor2.CBORTag:
            require(v.tag==60001 and type(v.value) is int and v.value>=0, "unrecognized original integer")
            v = -1-v.value
        require(v is None or type(v) in (bool,int,bytes,str), "unknown shared native atom")
        return v,len(caps.encode(v))
    for d in definitions:
        t,n = decode(d)
        require(n <= limit, "oversized shared original object")
        values.append(t)
        weights.append(n)
    result,size = decode(root)
    require(size == limit, "wrong decompressed query-session length")
    return result


def encode(value):
    raw = caps.encode(value)
    table = shared(value)
    zipper = zstandard.ZstdCompressor(level=3)
    options = [raw,table,zipper.compress(raw),zipper.compress(table)]
    i = min(range(len(options)),key=lambda j: len(options[j]))
    return b"SWbytes1"+pack(">BQ",i,len(raw))+options[i], [17+len(s) for s in options]


def decode(data, limit=1 << 30):
    require(type(data) is bytes and len(data)>=17 and data[:8]==b"SWbytes1", "invalid session transport")
    mode, size = unpack(">BQ",data[8:17])
    require(mode < 4 and size <= limit, "invalid source session limit")
    body = data[17:]
    if mode >= 2:
        decoded_size = zstandard.frame_content_size(body)
        require(0 <= decoded_size <= limit and (mode != 2 or decoded_size == size), "invalid compressed native length")
        body = zstandard.ZstdDecompressor().decompress(body,max_output_size=limit,allow_extra_data=False)
    if mode & 1:
        return restore(body,size)
    require(len(body)==size,"different literal query session length")
    return caps.decode(body)
