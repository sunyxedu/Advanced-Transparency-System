"""Compare native and shape-free historical archives and full original-source reads on identical queries."""

import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

import zstandard
from balance_radix import Head
from check_four_slot_windows import query_fixture
from check_four_slot_workloads import load
from ct_balance_log import route
from four_slot_archive import verify as physical_verify
from four_slot_publisher import Geometry
from hot_digit_portfolio import HotDigit, sha_optimal_runs
from implicit_digit_archive import Directory, pack_projection, verify
from named_prefix_patricia import Archive, Layout, LEXICAL
import named_patricia_source as src

OUT = Path('tmp/implicit-digit-2026-11-23')


def exercise(base, policy, queries, *, model=None, remember=False):
    if policy == 'sha-opt':
        recording = HotDigit(base, 'record')
        for root in base.roots[1:]:
            recording.emit(root)
        plan = {}
        for dates in recording.events.values():
            _, choices = sha_optimal_runs(dates)
            plan.update(choices)
    else:
        plan = None
    writer = HotDigit(base, policy, plan=plan)
    for root in base.roots[1:]:
        writer.store.roots.append(writer.emit(root))
    explicit, _ = writer.store.packed()
    actual, _ = pack_projection(writer)
    if policy == 'flat':
        assert explicit[8:] == actual[8:]
    start = process_time()
    directory = Directory(actual, remember=remember)
    load_seconds = process_time()-start
    assert [directory.root(e) for e in range(len(base.roots))] == [
        writer.store.root(e) for e in range(len(base.roots))]
    totals = Counter()
    lengths = []
    zipper = zstandard.ZstdCompressor(level=9)
    answers = sha256()
    for e,key,wanted,source in queries:
        packet = directory.proof(e,key)
        info = {}
        answer = verify(directory.layout,directory.root(e),key,packet,statistics=info)
        original = writer.store.proof(e,key)
        assert answer == physical_verify(directory.layout,directory.root(e),key,original)
        if source is None:
            assert answer == wanted
        totals['physical_path_bytes'] += len(original)
        totals['logical_path_bytes'] += len(packet)
        totals['hot_hits'] += info.get('hot_hits',0)
        totals['verifier_blocks'] += info.get('blocks',0)
        index = len(lengths)
        if model is not None:
            assert model[index] == len(packet)+64*info.get('hot_hits',0)
        lengths.append(len(packet))
        if source is not None:
            q, part, tree, raw, view = source
            full = src.response(directory,e,q,part,tree,raw)
            matched = src.read(directory.layout,directory.root(e),view,q,full,verify_point=verify)
            assert matched == wanted
            totals['native_full_bytes'] += len(full)
            totals['zstd_full_bytes'] += 3+len(zipper.compress(full))
            for at,body in matched:
                answers.update(at.to_bytes(8,'big')+sha256(body).digest())
    return (dict(queries=len(queries), roots=len(base.roots), explicit_archive=len(explicit),
                 logical_archive=len(actual), digest=sha256(actual).hexdigest(), returns=answers.hexdigest(),
                 remember=remember, load_cpu_seconds=load_seconds, **totals), lengths, actual, directory)


def synthetic():
    rng = Random(7607)
    # Populate all four true slots, then issue long runs that repeatedly change one slot.
    layout = Layout(0)
    buckets = [[] for _ in range(4)]
    for i in range(800):
        key = ('probe%d' % i).encode()
        buckets[route(key)>>254].append(key)
    base = Archive(Geometry(layout))
    history = [{}]
    for t in range(42):
        state = history[-1].copy()
        if t == 0:
            batch = [buckets[s][0] for s in (1,2,3)]
        elif t < 32:
            batch = [buckets[0][0]]
        else:
            batch = sorted(set(rng.choice(buckets[rng.randrange(4)][:20]) for _ in range(5)))
        edits = []
        for k in batch:
            current = state.get(k)
            h = Head(t+1, current.count+1 if current else 1, sha256(k+bytes([t])).digest())
            state[k] = h
            edits.append((k,route(k),h))
        base.append(edits)
        history.append(state)
    keys = [k for bucket in buckets for k in bucket[:22]]
    qs = [(e,k,values.get(k),None) for e,values in enumerate(history) for k in keys]
    ref,model,_,_ = exercise(base,'flat',qs)
    for policy in ('insured','insured-repeat','sha-opt','last'):
        measured,_,blob,directory = exercise(base,policy,qs,model=model,remember=policy=='sha-opt')
        assert measured['logical_archive'] == ref['logical_archive'] and measured['hot_hits'] > 0
        # Same root and true key, with truncated path or an unused trailing instruction.
        e,k,_,_ = qs[-1]
        proof = directory.proof(e,k)
        for bad in (proof[:-1],proof+b'\x00',bytes([proof[0]^1])+proof[1:]):
            try:
                verify(directory.layout,directory.root(e),k,bad)
            except (ValueError, AssertionError):
                pass
            else:
                raise AssertionError('invalid logical point proof was accepted')
        # Flip a genuine interior digest that is named in the chronological root table.
        private = directory.root(len(history)-1)
        offset = blob.index(private)
        corrupted = bytearray(blob); corrupted[offset] ^= 1
        try:
            Directory(bytes(corrupted))
        except (ValueError,AssertionError):
            pass
        else:
            raise AssertionError('modified committed node was accepted')
    print('5 packed histories, %d original point queries per history' % len(qs))


def genuine(case,width,axis,policies):
    _,frames,_,origin = load(case,width)
    base = Archive(Geometry(Layout(0 if axis=='hash' else LEXICAL)))
    for updates in frames:
        base.append(updates)
    raw,sample,views,query_rows = query_fixture(case,width)
    queries = [(e,q[0],wanted,(q,part,sample.tree.at(size),raw,views[e]))
               for e,size,q,part,wanted in query_rows]
    models = {}
    sizes = None
    path = OUT/f'{case}-{width}-{axis}'
    path.mkdir(parents=True,exist_ok=True)
    for policy in ('flat',*policies):
        item,lengths,blob,_ = exercise(base,policy,queries,model=sizes)
        (path/(policy+'.directory')).write_bytes(blob)
        if sizes is None:
            sizes = lengths
        else:
            assert item['logical_archive'] == models['flat']['logical_archive']
            assert item['returns'] == models['flat']['returns']
        models[policy] = item
        print(case,policy,item['queries'],item['hot_hits'],item['logical_archive'],item.get('zstd_full_bytes'),flush=True)
    (path/'results.json').write_text(json.dumps(dict(origin=origin,results=models),indent=2)+'\n')


def stock(case,axis,policies):
    from check_extended_source_queries import questions
    from check_four_slot_authority import served
    from check_four_slot_workloads import OUT as controls
    from check_named_prefix_patricia import calendar, inputs, trace
    from check_shared_window_service import wanted
    from multihead_repair_receiver import best_transport, transport
    from original_extension_indexes import build_case

    def materialize(base,policy):
        recorder = HotDigit(base,'record')
        plan = {}
        if policy == 'sha-opt':
            for root in base.roots[1:]:
                recorder.emit(root)
            for events in recorder.events.values():
                plan.update(sha_optimal_runs(events)[1])
        publisher = HotDigit(base,policy,plan=plan)
        for root in base.roots[1:]:
            publisher.store.roots.append(publisher.emit(root))
        blob,_ = pack_projection(publisher)
        return Directory(blob)

    size = {'go':144,'sabre':464}[case]
    label = case+str(size)
    control = controls/(label+'-certified')/(axis+'-radix4.cold')
    source,_ = transport(control.read_bytes())
    raw,labels,leaves,sample,trust,_ = inputs(case,size)
    _,_,expected,parts,_ = trace(labels,leaves,sample,trust,calendar(case,size,0))
    genuine_log = build_case(case,size)
    prefix = 0 if axis == 'hash' else LEXICAL
    base,views = src.authorize(Layout(prefix),trust,genuine_log.host,genuine_log.notes,source)
    assert list(views) == expected
    area = OUT/(label+'-stock-'+axis)
    area.mkdir(parents=True,exist_ok=True)
    outcomes = {}
    for policy in ('flat',*policies):
        reader = materialize(base,policy);measured = {}
        for cohort,popular in (('sparse',False),('popular',True)):
            requests = questions(genuine_log,'ordinary',popular)
            packets = []
            for epoch,pin,raw_root,key,lo,hi,last,_ in requests:
                history = parts.get(key,())
                index = bisect_right(history,epoch,key=lambda value:value[0])
                head = history[index-1][1] if index else None
                query = key,pin,raw_root,lo,hi,last
                packets.append(src.response(reader,epoch,query,head,sample.tree.at(views[epoch].size),raw))
            full,_ = best_transport([source,packets]);warm,_ = best_transport(packets)
            verifier = dict(materialize=materialize, verify_point=verify)
            verified,roots,result = served(trust,genuine_log.host,genuine_log.notes,prefix,policy,
                                          requests,full,**verifier)
            assert list(verified) == expected and result == wanted(genuine_log,requests)
            assert roots == [reader.root(e) for e in range(len(views))]
            if policy == 'insured' and cohort == 'sparse':
                altered = [list(req) for req in requests];altered[-1][-1] = bytes(32)
                try:
                    served(trust,genuine_log.host,genuine_log.notes,prefix,policy,altered,full,**verifier)
                except ValueError:
                    pass
                else:
                    raise AssertionError('accepted a different original checkpoint')
            (area/(policy+'-'+cohort+'.cold')).write_bytes(full)
            measured[cohort] = dict(queries=len(requests),warm=len(warm),cold=len(full))
        outcomes[policy] = measured
        print(label,policy,measured,flush=True)
    (area/'results.json').write_text(json.dumps(outcomes,indent=2)+'\n')


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('case',choices=('synthetic','go','sabre','argon'))
    args.add_argument('--axis',choices=('hash','lex'),default='hash')
    args.add_argument('--width',type=int,default=0)
    args.add_argument('--stock',action='store_true')
    args.add_argument('--policies',nargs='+',default=['insured','insured-repeat','sha-opt'])
    opts = args.parse_args()
    if opts.case == 'synthetic':
        synthetic()
    elif opts.stock:
        stock(opts.case,opts.axis,opts.policies)
    else:
        genuine(opts.case,opts.width,opts.axis,opts.policies)
