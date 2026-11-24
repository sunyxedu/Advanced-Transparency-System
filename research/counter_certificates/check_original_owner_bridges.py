"""Run bucket monitoring on genuine approved Go/Sabre projections and historical raw answers."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

from check_owner_bucket_bridges import peaks, point
from check_signed_native_hard import raw_sides
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode, decode
from original_extension_indexes import build_case
from owner_bucket_bridges import Anchor, Archive, content, hashed, local_path, read_local, read_monitor, read_range, LOW, HIGH
from owner_bucket_wire import pack, unpack
from owner_bucket_first import absence, read_absence
from vindex_history import verify_raw_records


def size(obj):
    raw = encode(obj)
    return min(len(raw), len(zlib.compress(raw,9)))


def portable(anchor):
    return [anchor.a, anchor.n, anchor.table, anchor.left, anchor.right]


def first_absence(arc, count, p, q):
    roots = [arc.tables[c].anchor for c in peaks(count)]
    openings, queries = [], []
    def make(anchor):
        if anchor.a >= p:
            return
        if anchor.a+anchor.n <= p:
            queries.append(arc.range_proof(anchor.a,anchor.n,q))
            return
        half = anchor.n//2
        for child in (anchor.a,anchor.a+half):
            if child < p:
                older = arc.tables[child,half].anchor
                openings.append(portable(older))
                make(older)
    for root in roots:
        make(root)
    return [openings,queries],roots


def check_first(cap, roots, p, q, packet):
    opened, answers = map(iter,packet)
    hops = 0
    def visit(anchor):
        nonlocal hops
        if anchor.a >= p:
            return
        if anchor.a+anchor.n <= p:
            assert not read_range(anchor,cap,q,next(answers))
            hops += 1
            return
        half = anchor.n//2
        for offset,hv in ((anchor.a,anchor.left),(anchor.a+half,anchor.right)):
            if offset < p:
                child = Anchor(*next(opened))
                assert (child.a,child.n)==(offset,half) and child.digest()==hv
                visit(child)
    for root in roots:
        visit(root)
    assert next(opened,None) is None and next(answers,None) is None
    return hops


def run(case, end, profile='fixed'):
    d = build_case(case, end, verified=True)
    base = Path('tmp/large-original-source-2026-11-22')/case/str(end)
    cuts = [state.size for state in d.views['ordinary'][1:]]
    source = base/'published'/str(len(cuts))/'source.receipt'
    events = [(point(route(k),p),TreeHash.leaf(body)) for p,(body,labels) in enumerate(zip(d.raw,d.labels,strict=True))
              for k in sorted(set(labels))]
    assert profile in ('fixed','online')
    cap = max(2,len(events).bit_length()) if profile == 'fixed' else 'online'
    arc = Archive(cap)
    stop = 0
    snapshots, releases = [], []
    receipt_id = sha256(source.read_bytes()).digest()
    for raw_end in cuts:
        before = arc.audit_rows
        while stop < len(events) and int.from_bytes(events[stop][0][-8:],'big') < raw_end:
            arc.append(*events[stop])
            stop += 1
        heads = [portable(arc.tables[c].anchor) for c in peaks(stop)]
        raw_root = d.tree.at(raw_end).root
        snapshots.append((raw_end,stop,raw_root,heads))
        releases.append(dict(raw_end=raw_end,occurrences=stop,peak_count=len(heads),
                             audit_descriptor_visits=arc.audit_rows-before,
                             local_derived_head=hashed(b'ObSrc001',cap,d.trust.policy,receipt_id,raw_end,raw_root,stop,heads).hex()))
    assert stop == len(events)
    pins = {coord: table.anchor.table for coord,table in arc.tables.items()}
    # Fully materialized direct sorted dictionaries are a generous comparison for
    # the receiver. Their independent old roots are granted to it outside the wire.
    sorted_rows = {c: [arc.row(*c,i) for i in range(c[1])] for c in arc.tables}
    plain_heads = {c:content(rows) for c,rows in sorted_rows.items()}
    counts = Counter()
    firsts = set()
    pooled = defaultdict(list)
    for p, (q, val) in enumerate(events):
        raw_pos = int.from_bytes(q[-8:],'big')
        assert val == TreeHash.leaf(d.raw[raw_pos])
        first = q[:32] not in firsts
        if first:
            firsts.add(q[:32])
            release = next(n for _,n,_,_ in snapshots if p<n)
            query = q[:32]+bytes(8), q[:32]+b'\xff'*8
            packet, roots = first_absence(arc,release,p,query)
            counts['first_absence_catalogues'] += check_first(cap,roots,p,query,decode(encode(packet)))
            counts['first_absence_anchored_bytes'] += size(packet)
        for regime, sizes in [('once',[len(events)]),('original_cuts',[s[1] for s in snapshots])]:
            previous = 0
            for n in sizes:
                if p >= n:
                    continue
                a, top = next((a,s) for a,s in peaks(n) if a <= p < a+s)
                if previous == top:
                    continue
                t = arc.tables[a,top]
                if first and raw_pos:
                    guard_window = (q[:32]+bytes(8),q)
                    guard = absence(arc,a,top,p,guard_window,previous)
                    read_absence(t.anchor,cap,p,guard_window,decode(encode(guard)),previous)
                    counts[regime+'_earlier_value_guard_bytes'] += size(guard)
                    counts[regime+'_earlier_value_guards'] += 1
                for name, independent in [('links',False),('independent_same',True)]:
                    packet = arc.monitor(a,top,p,q,previous,independent=independent,live_only=True)
                    read_monitor(t.anchor,cap,p,q,val,decode(encode(packet)),previous,
                                 prior_tables=pins if independent else None,live_only=True)
                    smaller = pack(t.anchor,cap,p,q,val,packet,previous)
                    restored = unpack(t.anchor,cap,p,q,val,decode(encode(smaller)),previous)
                    read_monitor(t.anchor,cap,p,q,val,restored,previous,
                                 prior_tables=pins if independent else None,live_only=True)
                    counts[regime+'_'+name+'_bytes'] += size(packet)
                    counts[regime+'_'+name+'_compact_bytes'] += size(smaller)
                    if regime=='once':
                        pooled[q[:32],name].append(smaller)
                    counts[regime+'_'+name+'_outer_siblings'] += sum(map(len,packet[0]))
                plain = []
                a0, n0 = a, top
                while n0 > previous:
                    if n0 == top or (a0//n0)%2 == 0:
                        path = local_path(sorted_rows[a0,n0],q)
                        direct_cell = [LOW,HIGH,n0,plain_heads[a0,n0],[],[]]
                        assert read_local(direct_cell,q,path) == val
                        plain.append(path)
                    n0 //= 2
                    a0 += n0 if p >= a0+n0 else 0
                counts[regime+'_direct_sorted_bytes'] += size(plain)
                counts[regime+'_direct_sorted_compact_bytes'] += size([x[1] for x in plain])
                if regime=='once':
                    pooled[q[:32],'direct_sorted'].append([x[1] for x in plain])
                counts[regime+'_owner_contacts'] += 1
                previous = top
    for (_,name),packets in pooled.items():
        counts['once_'+name+'_whole_owner_bundle_bytes'] += size(packets)

    selected = Counter(k for labels in d.labels for k in set(labels))
    names = list(dict.fromkeys([selected.most_common(1)[0][0], min(selected), max(selected), b'absent-owner-probe']))
    results = Counter()
    for raw_end, n, root, _ in snapshots:
        for name in names:
            for start in sorted({0,raw_end//2}):
                window = point(route(name),start), point(route(name),raw_end)
                cells = [arc.range_proof(a,s,window) for a,s in peaks(n)]
                output = [o for coord,z in zip(peaks(n),decode(encode(cells)),strict=True)
                          for o in read_range(arc.tables[coord].anchor,cap,window,z)]
                positions = [int.from_bytes(q[-8:],'big') for q,_ in output]
                assert positions == [p for p in range(start,raw_end) if name in d.labels[p]]
                records = [d.raw[p] for p in positions]
                raw = raw_sides(d.tree.at(raw_end),positions,d.raw) if positions else b''
                if positions:
                    sides = [raw[i:i+32] for i in range(0,len(raw),32)]
                    assert list(verify_raw_records(raw_end,root,tuple(positions),tuple(records),tuple(sides))) == list(zip(positions,records))
                assert all(digest == TreeHash.leaf(body) for (_,digest),body in zip(output,records,strict=True))
                results['queries'] += 1
                results['returned_originals'] += len(records)
                results['original_bytes'] += sum(map(len,records))
                results['raw_opening_bytes'] += len(raw)
                results['query_bytes_with_originals_after_enrollment'] += size([raw_end,name,start,cells,records,raw])
    tables = list(arc.tables.values())
    kept = dict(catalogues=len(tables),descriptors=sum(len(t.cells) for t in tables),
                encoded_cells_bytes=sum(len(encode(t.cells)) for t in tables),
                cached_table_words=sum(len(t.nodes) for t in tables),
                packed_merge_u64_words=sum(len(r.words)+len(r.ranks) for r in arc.routes.values()),
                history_anchor_wire=sum(len(encode(portable(t.anchor))) for t in tables),
                original_enrollment_release_bytes=len(encode(snapshots)), live_peak_rows=sum(map(len,arc.active.values())))
    cold = dict(original_records=len(d.raw),original_bytes=sum(map(len,d.raw)),calendar=cuts,
                encoded_complete_raw_bytes=len(encode(d.raw)),signed_link_bytes=len(encode(d.signature)),
                CARRY_receipt_bytes=source.stat().st_size,original_BI_receipt_bytes=d.receipts['ordinary'].stat().st_size,
                original_BG2_receipt_bytes=d.receipts['grouped'].stat().st_size,approved_wasm_sha256=d.trust.policy.hex(),
                approved_wasm_install_bytes=d.wasm.stat().st_size)
    return dict(case=case,raw_source=cold,normalized_occurrences=len(events),distinct_keys=len(selected),cap=cap,
                published=releases,owner=dict(counts),range=dict(results),archive=kept,
                publisher_content_rows=arc.built_rows,public_audit_descriptor_visits=arc.audit_rows,
                worst_one_occurrence_audit_visits=arc.peak_audit)


if __name__ == '__main__':
    print(json.dumps(run(sys.argv[1],int(sys.argv[2]),*sys.argv[3:]),indent=2))
