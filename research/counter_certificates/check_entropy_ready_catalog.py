"""Measure eager and paced roots against the same approved chronological mapper and old requests."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from math import log2
from pathlib import Path

import zstandard

from check_catalog_splice_source import collect
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from delayed_run_schedule import Span, promotion
from entropy_ready_catalog import History, covered, sum_work
from entropy_ready_catalog_cut import open_window, receive
from entropy_ready_fold import FlatHistory, fold, receive as receive_flat
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import query_packet, verify_query
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from posting_block_catalog import advance
from rank_page_batches import Ed25519
from vindex_history import verify_raw_records


OUT = Path('tmp/entropy-ready-catalog-2026-11-25')
ZIP = zstandard.ZstdCompressor(level=3)


def summary(values):
    ordered = sorted(values)
    return dict(total=sum(ordered), max=max(ordered, default=0),
                p99=ordered[(99*len(ordered)-1)//100] if ordered else 0)


def full_run_clock(t, *, short_window=False):
    """Integer slots in the same causal clock if each child is scanned to singleton leaves."""
    quota = 0
    for h in range(1, t.bit_length()+1):
        s = 1 << h
        end = (t-1)//s*s
        start = end + (s//4 if s >= 4 else 0)
        duration = s//8 if short_window and s >= 8 else max(1, s//4)
        if end >= s and start < t <= start+duration:
            quota += 3*s//duration
    return quota


def archive_prices(cells):
    seen, internal = set(), 0
    for node in cells:
        stack = [node]
        while stack:
            root = stack.pop()
            d = root.head.digest
            if d in seen:
                continue
            seen.add(d)
            if root.left is not None:
                internal += 1
                stack.extend((root.left, root.right))
    return dict(unique_leaves=len(seen)-internal, unique_internal=internal)


def signed_query(keys, asked, request, wire):
    message, seal, evidence, bodies, sides = decode(wire)
    alg, pub = keys
    require(Ed25519().verify(pub, message, seal), 'bad experimental checkpoint signature')
    tag, case, policy, raw_date, raw_root, n, roots = decode(message)
    require((tag,case,policy,raw_date,raw_root) == (alg,*asked), 'wrong pinned original source')
    key, lo, hi, latest = request
    require(0 <= lo <= hi <= raw_date, 'outside original calendar')
    if tag == b'priced-ready-01':
        hits = receive(roots, n, key, lo, hi, evidence, latest=latest)
    elif tag == b'folded-ready-01':
        hits = receive_flat(roots, n, key, lo, hi, evidence, latest=latest)
    else:
        require(tag == b'priced-eager-01' and len(roots) == n.bit_count(), 'wrong eager grammar')
        hits = verify_query(roots, key, lo, hi, evidence, latest=latest)
    require(len(hits) == len(bodies) and all(TreeHash.leaf(raw) == d for raw, (_,d) in zip(bodies,hits)),
            'wrong original values')
    require(len(sides) % 32 == 0, 'invalid raw proof length')
    positions = [pos for pos, _ in hits]
    if positions:
        verify_raw_records(raw_date, raw_root, positions, tuple(bodies),
                           tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:
        require(not sides, 'unused raw side hash')
    return positions


def rejected(action):
    try:
        action()
    except (AssertionError, ValueError, TypeError, IndexError, KeyError):
        return True
    return False


def run(case):
    rows, raw, dates, labels, oracle, policy, auth = collect(case)
    require([sorted(set(g)) for g in labels] == [sorted(set(g)) for g in oracle], 'unmatched source labels')
    nodes = []
    sizes = [0]
    for p, names in enumerate(labels):
        rh = TreeHash.leaf(rows[p])
        nodes.extend(leaf(k,p,rh) for k in sorted(set(names)))
        sizes.append(len(nodes))
    n = len(nodes)
    pub, secret = Ed25519().new_key()
    clock = History()
    flat = FlatHistory()
    eager, counts, baseline = [], Counter(), {}
    selected_occurrences = {sizes[t] for t in dates}
    eager_heads = {0: []}
    work = {k: [] for k in ('eager_join','ready_join','eager_steps','ready_steps','ready_reserved',
                              'full_eager_join','full_ready_reserved','full_flat_reserved','flat_join',
                              'flat_steps','flat_reserved','flat_metadata')}
    epoch_joins = {k: [] for k in ('eager','ready','flat')}
    for t, node in enumerate(nodes, 1):
        def finished(cell):
            width = cell.root.head.n
            baseline[Span(t-width,width.bit_length()-1)] = cell.root
        eager, added, price = advance(eager, counts, [node], finished)
        counts.update(added)
        if t in selected_occurrences:
            eager_heads[t] = [c.root for c in eager]
        phase_joins = price['aligned_joins']+price['assembly_joins']
        p = price['scanned_pieces']
        work['eager_join'].append(phase_joins)
        # One scan/input, one placement/result piece, one event/native join, one task completion.
        # Across all carries, output piece counts sum to scans minus the pure joins.
        carries = (t & -t).bit_length()-1
        work['eager_steps'].append(2*p-price['aligned_joins']+phase_joins+carries)
        work['full_eager_join'].append((1 << (carries+1))-2-carries)
        work['full_ready_reserved'].append(full_run_clock(t))
        work['full_flat_reserved'].append(full_run_clock(t,short_window=True))
        before = flat.hashes
        flat_head, price = flat.append(node)
        work['flat_join'].append(price['pure']+price['upper'])
        work['flat_steps'].append(sum_work(price))
        work['flat_reserved'].append(price['quota'])
        work['flat_metadata'].append(flat.hashes-before)
        _, price = clock.append(node)
        work['ready_join'].append(price['pure']+price['upper'])
        work['ready_steps'].append(sum_work(price))
        work['ready_reserved'].append(price['quota'])
        span = promotion(t, t)
        if t < 64 or t % 29 == 0 or t in selected_occurrences:
            require(flat_head == fold(clock.ready[s].root.head.digest for s in covered(t)),
                    'causal folded head differs from directly hashing every eager-authenticated ready root')
        if span is not None:
            require(flat.ready[span].root.head.digest == baseline[span].head.digest, 'short-window root mismatch')
            require(clock.ready[span].root.head.digest == baseline[span].head.digest,
                    'announced catalogue differs from the independently completed eager tree')
    endpoints = [sizes[t] for t in dates]
    for az in ('eager','ready','flat'):
        first = 0
        for last in endpoints:
            epoch_joins[az].append(sum(work[az+'_join'][first:last]))
            first = last

    algs = (b'priced-ready-01', b'priced-eager-01', b'folded-ready-01')
    signed_heads = {alg: [] for alg in algs}
    for date, count in zip(dates,endpoints,strict=True):
        origin = [case.encode(),policy,date,raw.at(date).root]
        for tag in algs:
            pin = {algs[0]:clock.head(count), algs[1]:[v.head.digest for v in eager_heads[count]],
                   algs[2]:flat.head(count)}[tag]
            msg = encode([tag,*origin,count,pin])
            signed_heads[tag].append((msg,Ed25519().sign(secret,msg)))
    names = sorted(counts)
    hot = max(names,key=counts.get)
    rare = min(names,key=counts.get)
    absent = b'!!never-emitted-ready-catalog!!'
    require(absent not in counts, 'absence fixture collides')
    wires = {alg.decode(): Counter() for alg in algs}
    cost_by_class = {}
    checked = []
    dates_chosen = sorted({(len(dates)-1)*i//5 for i in range(6)})
    for epoch in dates_chosen:
        date, count = dates[epoch], endpoints[epoch]
        ask = [case.encode(),policy,date,raw.at(date).root]
        for test, key, lo, hi, latest in [('absent',absent,0,date,False),('rare',rare,0,date,False),
                                         ('latest',hot,0,date,True),('hot-window',hot,max(0,date-20),date,False),
                                         ('hot-full',hot,0,date,False)]:
            req = (key,lo,hi,latest)
            truth = [p for p in range(lo,hi) if key in oracle[p]]
            if latest:
                truth = truth[-1:]
            bodies = [rows[p] for p in truth]
            sides = raw_sides(raw.at(date),truth,rows) if truth else b''
            for tag in algs:
                if tag == algs[0]:
                    cut = open_window(clock,count,key,lo,hi,latest=latest)
                    _,_,inner = decode(cut)
                    metadata = len(cut)-len(inner)
                elif tag == algs[2]:
                    cut = flat.open(count,key,lo,hi,latest=latest)
                    metadata = 0
                else:
                    cut = query_packet(eager_heads[count],key,lo,hi,latest=latest)
                    metadata = 0
                head = signed_heads[tag][epoch]
                wire = encode([*head,cut,bodies,sides])
                results = signed_query((tag,pub),ask,req,wire)
                require(results == truth,'cold response did not match the original stateful program')
                row = dict(queries=1, wire_bytes=len(wire), zstd_bytes=len(ZIP.compress(wire)),
                           statement_signature_bytes=len(head[0])+len(head[1]), metadata_bytes=metadata,
                           raw_bytes=sum(map(len,bodies)), raw_proof_bytes=len(sides), returned=len(bodies))
                wires[tag.decode()].update(row)
                cost_by_class.setdefault(test,{}).setdefault(tag.decode(),Counter()).update(row)
                checked.append(sha256(encode([req,results])).hexdigest())
                if epoch == dates_chosen[-1] and test == 'latest' and tag == algs[0]:
                    visible, words, inner = decode(cut)
                    require(bool(words) and rejected(lambda: receive(clock.head(count),count,key,lo,hi,
                            encode([visible,bytes([words[0]^1])+words[1:],inner]),latest=latest)), 'corrupt shared cut accepted')
                    require(rejected(lambda: receive(clock.head(count-1),count,key,lo,hi,cut,latest=latest)),
                            'prior real root accepted')
                    require(rejected(lambda: signed_query((tag,pub),ask,req,encode([*head,cut,[b'new value'],sides]))),
                            'substituted original row accepted')

                if epoch == dates_chosen[-1] and test == 'latest' and tag == algs[2]:
                    env = decode(cut)
                    env[-1] = env[-1][:-1]+bytes([env[-1][-1]^1])
                    require(rejected(lambda: receive_flat(flat.head(count),count,key,lo,hi,
                                                          encode(env),latest=latest)), 'corrupt folded cut accepted')
                    require(rejected(lambda: receive_flat(flat.head(count-1),count,key,lo,hi,cut,latest=latest)),
                            'prior folded root accepted')
    eager_arch = archive_prices([*nodes,*baseline.values()])
    recent = archive_prices(c.root for c in clock.ready.values())
    physical = {}
    for tag, heads in signed_heads.items():
        physical[tag.decode()] = sum(len(msg)+len(seal) for msg,seal in heads)
    raw_work = {k:summary([sum(v[sizes[p]:sizes[p+1]]) for p in range(len(rows))]) for k,v in work.items()}
    remaining = {k:sum(work['eager_join'])-sum(work[k+'_join']) for k in ('ready','flat')}
    return dict(case=case, raw_rows=len(rows), original_dates=dates, distinct=len(names), normalized=n,
                frequencies_entropy=sum(c/n*log2(n/c) for c in counts.values()), source=auth,
                source_role='original signature and full approved local mapper replay; three locally signed derived formats',
                ordinal_work={k:summary(v) for k,v in work.items()}, per_original_row_work=raw_work,
                calendar_joins=epoch_joins, uncomputed_eager_native_joins_at_last_release=remaining,
                flat_scratch_mark_writes=flat.marks.writes, flat_live_mark_slots=flat.marks.occupied,
                flat_native_fast_prepared=len(flat.prepared),
                flat_published_heads=len(flat.folds)-1, flat_history_registration_hashes=flat.hashes,
                calendar_occurrences=endpoints, cover_counts=[len(covered(z)) for z in endpoints],
                eager_peak_counts=[z.bit_count() for z in endpoints], eager_complete=archive_prices(eager_heads[n]),
                eager_archive=eager_arch, ready_archive=recent, unfinished_jobs=len(clock.jobs),
                metadata_hashes=clock.archive.ledger.calls, metadata_internal_cells=clock.archive.nodes,
                metadata_hash_input_bytes=clock.archive.ledger.input_bytes, signed_head_bytes=physical,
                queries=wires, query_by_class=cost_by_class, verified_returns_sha256=sha256(encode(checked)).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+')
    args = parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    for case in args.cases:
        result = run(case)
        (OUT/(case+'.json')).write_text(json.dumps(result, indent=2)+'\n')
        print(case, result['normalized'], result['ordinal_work'], result['queries'], flush=True)
