"""Shared-window control that checks the original mapper and opens entire selected normalized groups."""

from bisect import bisect_left
from collections import defaultdict

import compact_manifest_projection as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
import shared_window_inputs as raw
from shared_window_service import checked_requests, release
from vindex_history import digest, uint


def _routes(requests):
    require(all(type(q) in (tuple,list) and len(q)==8 and type(q[3]) is bytes for q in requests),
            "invalid original window request")
    return tuple(route(key) for key in sorted({q[3] for q in requests}))


def _required(by_key, requests):
    # For each key the original frame intervals are disjoint and chronological.
    lookup = {k: ([ref.first for _,ref in refs], [ref.last for _,ref in refs], refs) for k,refs in by_key.items()}
    spans = defaultdict(set)
    for _,_,_,name,lo,hi,latest,_ in requests:
        key = route(name)
        if lo < hi and key in lookup:
            first, last, _ = lookup[key]
            a, b = bisect_left(last,lo), bisect_left(first,hi)
            if a < b:
                spans[key].add((b-1 if latest else a, b))
    wanted = set()
    for key, intervals in spans.items():
        end = 0
        refs = lookup[key][2]
        for a,b in sorted(intervals):
            for i,_ in refs[max(a,end):b]:
                wanted.add((i,key))
            end = max(end,b)
    return wanted


def _table(entries, hashes=False):
    require(type(entries) is list, "invalid shared payload dictionary")
    result, previous = {}, -1
    for item in entries:
        require(type(item) is list and len(item)==2, "invalid shared payload entry")
        i, value = item
        require(uint(i) and previous<i and (digest(value) if hashes else type(value) is bytes),
                "invalid shared payload or position")
        result[i] = value
        previous = i
    return result


def _answers(requests, positions):
    for _,_,_,name,lo,hi,latest,_ in requests:
        p = positions.get(route(name), ())
        a,b = bisect_left(p,lo),bisect_left(p,hi)
        yield p[max(a,b-1) if latest else a:b]


def produce(kind, requests, frames, records, labels, tree, source, views):
    """Discovery uses original bytes and per-record keys on the publisher only."""
    pins = checked_requests(kind,requests,source,views)
    by_key, groups, positions = defaultdict(list), defaultdict(list), defaultdict(list)
    for i,m in enumerate(frames,1):
        for k,ref in m.rows:
            by_key[k].append((i,ref))
        for p in range(m.base,m.base+m.count):
            for name in set(labels[p]):
                key=route(name)
                groups[i,key].append(p)
                positions[key].append(p)
    required = _required(by_key,requests)
    output = {p for hits in _answers(requests,positions) for p in hits}
    payloads = {p:records[p] for p in sorted(output)}
    missing = {p for g in required for p in groups[g] if p not in payloads}
    extra = {p:TreeHash.leaf(records[p]) for p in sorted(missing)}
    table = compact.encode(frames,_routes(requests),payloads,extra=extra,positions=groups,required=required)
    certified = {size:h for size,h,_ in (release(kind,v) for v in views.values())}
    return [b"SWsource",[[p,v] for p,v in payloads.items()],[[p,d] for p,d in extra.items()],
            table,raw.produce(tree,pins,certified,payloads)]


def verify(kind, carry, signed, requests, packet, sumdb=None,*,observed=None):
    require(type(packet) is list and len(packet)==5 and packet[0]==b"SWsource",
            "incorrect full-source window transcript")
    _, blobs, hashes, table, bridge = packet
    payloads, extra = _table(blobs), _table(hashes,True)
    projection, expanded = compact.disclose(carry,signed,table,_routes(requests),payloads,extra=extra,sumdb=sumdb)
    source = projection.binary if kind=="ordinary" else projection.grouped
    sequence = projection.binary_views if kind=="ordinary" else projection.grouped_views
    views = dict(enumerate(sequence))
    pins = checked_requests(kind,requests,source,views)
    certified = {size:h for size,h,_ in (release(kind,v) for v in views.values())}
    raw.verify(pins,certified,payloads,bridge)
    needed = _required(projection.by_key,requests)
    require(needed.issubset(expanded),"source disclosure omits required group positions")
    positions = defaultdict(list)
    for frame,key in sorted(needed):
        positions[key].extend(expanded[frame,key])
    require(set(extra)=={p for items in positions.values() for p in items if p not in payloads},
            "extra original hashes are outside the necessary groups")
    results, used = [], set()
    for matches in _answers(requests,positions):
        require(all(p in payloads for p in matches),"missing verified original bytes")
        results.append(tuple((p,payloads[p]) for p in matches))
        used.update(matches)
    require(used==set(payloads),"unreturned raw payloads in the source control")
    if observed is not None:observed['projection']=projection
    return results
