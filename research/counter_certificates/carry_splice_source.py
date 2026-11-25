"""Derive every published-splice checkpoint directly from the original resolved CARRY statement."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from types import SimpleNamespace

import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
from detached_graph_read import signed_link
from catalog_splice_epoch import peak_sizes, untouched
from issued_catalog_splice import current, verify as verify_splice
import nested_postings as history
from ordered_catalog_receipt import digest as catalog_digest, verify_query
from ordered_catalog_splice import leaf
from packed_digit_runs import require
import rfc_source_batch as raw
from shared_manifest_source import authenticate, check_frame_chain
from vindex_cold_public import decode_increasing
from vindex_history import verify_raw_records


@dataclass(slots=True)
class Source:
    dates: list
    raw_roots: list
    names: dict
    hashes: dict
    bodies: dict
    signed_size: int
    signed_root: bytes
    receipt_target: bytes
    mapped: list
    costs: dict


def requested(names, queries, dates):
    out = []
    issued = set(dates)|{0}
    for t,k,lo,hi,latest in queries:
        require(type(t) is int and t in issued and key_bytes(k) and type(lo) is int and type(hi) is int
                and 0 <= lo <= hi <= t and type(latest) is bool, 'invalid original historical request')
        ps = names.get(k,())
        a,b = bisect_left(ps,lo),bisect_left(ps,hi)
        out.append(ps[b-1:b] if latest and a < b else ps[a:b])
    return out


def raw_tiles(start,end,mapped,hashes,data):
    require(type(data) is bytes and len(data)%32 == 0,'truncated original tile opening')
    used = joins = 0
    roots = []
    for width in raw.aligned_widths(start,end):
        right = start+width
        if bisect_left(mapped,right)-bisect_left(mapped,start) == width:
            layer = [hashes[p] for p in range(start,right)]
            while len(layer) > 1:
                layer = [TreeHash.join(layer[i],layer[i+1]) for i in range(0,len(layer),2)]
            value = layer[0]
            joins += width-1
        else:
            value = data[used:used+32]
            require(len(value) == 32,'missing original covered-tile hash')
            used += 32
        roots.append((width,value))
        start = right
    require(used == len(data),'extra original tile')
    return roots,joins


def source(trust, receipt, host, note, packet, queries):
    original = authenticate(trust,receipt,host)
    signed,frames,columns,hash_data,records = packet
    require(type(frames) is list and len(frames) == original.epochs and type(columns) is list
            and type(records) is list and type(hash_data) is bytes, 'invalid registered source wire')
    dates = []
    base = 0
    for end,data in frames:
        require(type(end) is int and base < end <= original.size and end-base <= 1 << 20 and type(data) is bytes,
                'invalid raw epoch extent')
        dates.append(end)
        base = end
    require(base == original.size,'source does not reach the original CARRY checkpoint')
    names = {}
    for k,tape in columns:
        require(key_bytes(k) and type(tape) is bytes and k not in names,'invalid or duplicate original literal name')
        ps = decode_increasing(tape)
        require(ps and ps[-1] < base, 'invalid original occurrence')
        names[k] = ps
    require(list(names) == sorted(names),'noncanonical literal name catalogue')
    hits = requested(names,queries,dates)
    returned = sorted({p for ps in hits for p in ps})
    require(len(records) == len(returned) and all(type(v) is bytes for v in records),'missing or extra original raw body')
    payloads = dict(zip(returned,records,strict=True))
    mapped = sorted({p for ps in names.values() for p in ps})
    missing = [p for p in mapped if p not in payloads]
    require(len(hash_data) == 32*len(missing),'missing or extra original mapped leaf digest')
    hashes = {p:TreeHash.leaf(v) for p,v in payloads.items()}
    hashes.update((p,hash_data[32*i:32*(i+1)]) for i,p in enumerate(missing))
    tiles,raw_roots,stack = [],[],[]
    offset = opaque_words = tile_joins = 0
    for end,data in frames:
        roots,joins = raw_tiles(offset,end,mapped,hashes,data)
        for width,value in roots:
            raw.push_aligned(stack,width,value)
        offset = end
        tile_joins += joins
        opaque_words += len(data)//32
        tiles.append(tuple(v for _,v in roots))
        raw_roots.append(raw.fold(tuple(d for _,d in stack)))
    groups = [[] for _ in dates]
    incidences = count = 0
    routes = set()
    for k,ps in names.items():
        rk = route(k)
        require(rk not in routes, 'colliding literal source routes')
        routes.add(rk)
        i = 0
        while i < len(ps):
            e = bisect_right(dates,ps[i])
            stop = bisect_left(ps,dates[e],i)
            peaks = []
            for ordinal,p in enumerate(ps[i:stop]):
                history.carry(ordinal,peaks,history.atom(p,hashes[p]),history.join)
            ref = history.fold(peaks,history.join)
            groups[e].append((rk,ref))
            count += 1
            incidences += stop-i
            i = stop
    statements = tuple(manifest.Manifest(trust.policy,start,end-start,roots,tuple(rs)) for start,end,roots,rs in
                       zip([0,*dates[:-1]],dates,tiles,groups,strict=True))
    check_frame_chain(original,statements)
    signed_size,signed_root = signed_link(trust.origin,signed,SimpleNamespace(size=base,raw=raw_roots[-1]),note)
    return Source(dates,raw_roots,names,hashes,payloads,signed_size,signed_root,original.target,mapped,
                  dict(frames=len(dates), tiles=sum(map(len,tiles)), names=len(names), groups=count,
                       incidences=incidences,mapped=len(mapped), carried_hashes=len(missing),returned=len(records),
                       atom_hashes=incidences, posting_joins=incidences-count,opaque_tile_words=opaque_words,
                       recomputed_tile_joins=tile_joins))


def directories(src, cuts=None):
    require(cuts is None or len(cuts) == len(src.dates),'wrong catalogue transition count')
    by_position = defaultdict(list)
    for k,ps in src.names.items():
        for p in ps:
            by_position[p].append(k)
    old = []
    n = work = 0
    out = []
    first = 0
    for e,(t,r) in enumerate(zip(src.dates,src.raw_roots,strict=True)):
        end = bisect_left(src.mapped,t,first)
        incoming = [leaf(k,p,src.hashes[p]) for p in src.mapped[first:end] for k in by_position[p]]
        first = end
        if cuts is None:
            keep = untouched(n,len(incoming))
            suffix,cost = current(old[keep:],incoming,peak_sizes(n+len(incoming))[keep:],'published-splice')
            old = [*old[:keep],*suffix]
            roots = [catalog_digest(v) for v in old]
            work += cost
        else:
            old,count = verify_splice(n,old,incoming,cuts[e],'published-splice')
            roots = old
            work += count
        n += len(incoming)
        out.append([t,r,n,roots])
    return out,work


def answer(src, queries):
    return [[(p,src.bodies[p]) for p in hits] for hits in requested(src.names,queries,src.dates)]


def read_enrolled(roots, requests, cuts, records):
    """The roots are separately retained from a successful original CARRY enrollment."""
    table = {t:(raw,heads) for t,raw,_,heads in roots}
    require(len(table) == len(roots) and 0 not in table,'ambiguous retained catalogue')
    table[0] = TreeHash.empty,[]
    require(len(cuts) == len(requests),'wrong splice query opening count')
    claims, hashes = [],{}
    for q,(cut,sides) in zip(requests,cuts,strict=True):
        t,key,lo,hi,last = q
        require(type(t) is int and t in table and key_bytes(key) and type(lo) is int and type(hi) is int and
                0 <= lo <= hi <= t and type(last) is bool, 'unrelated enrolled historical window')
        root,pins = table[t]
        found = verify_query(pins,key,lo,hi,cut,latest=last)
        for p,h in found:
            require(hashes.setdefault(p,h) == h,'conflicting original raw position')
        require(type(sides) is bytes and len(sides)%32 == 0,'invalid native raw frontier')
        claims.append((t,root,[p for p,_ in found],sides))
    require(len(records) == len(hashes) and all(type(v) is bytes for v in records), 'different original output population')
    payloads = dict(zip(sorted(hashes),records,strict=True))
    require(all(TreeHash.leaf(v) == hashes[p] for p,v in payloads.items()), 'incorrect actual returned record')
    results = []
    for t,root,positions,sides in claims:
        answer = [(p,payloads[p]) for p in positions]
        if answer:
            verify_raw_records(t,root,tuple(positions),tuple(v for _,v in answer),
                               tuple(sides[i:i+32] for i in range(0,len(sides),32)))
        else:
            require(not sides,'unused raw words for empty answer')
        results.append(answer)
    return results
