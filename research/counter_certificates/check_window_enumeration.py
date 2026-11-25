"""Re-run the signed raw policy, compare its old native states, and enumerate authenticated content slices."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from struct import pack
from subprocess import run
from tempfile import NamedTemporaryFile
from resource import RUSAGE_CHILDREN, getrusage
from time import perf_counter, process_time
from types import SimpleNamespace

from bench_vindex_dated_storage import Original
from check_ct_certified_service import policy
from check_matched_vindex_pages import Points, save_report
from check_scoped_vm_service import original_heads
from check_shared_window_genesis import config
from check_version_page_service import AREA as PAGE_AREA, load, verify_service
from check_window_content_roots import OUT
import checkpoint_manifest as manifest
import checkpoint_service as checkpoint
import compact_checkpoint_query as cold
from ct_cold_disclosure import TreeHash
from endpoint_answer_classes import EndpointClasses
from external_vm_prefix import View
from live_vindex_release import LiveVIndex
from nested_postings import atom
from packed_digit_runs import require
from shared_window_outputs import compile_windows
from shared_window_service import Coverage
from source_public_sample import load as load_sample
from vindex_external_audit import ExternalAudit, VALUE
from vindex_history import leaf, fold
from window_content_roots import AllEndingRanges, content_roots


def children_cpu():
    use = getrusage(RUSAGE_CHILDREN)
    return use.ru_utime+use.ru_stime


def native_binary():
    OUT.mkdir(parents=True,exist_ok=True)
    exe = (OUT/'all-window-native').resolve()
    program = Path(__file__).parent/'all_window_native/main.go'
    with NamedTemporaryFile(dir=OUT,delete=False) as f:
        binary = Path(f.name)
    try:
        run([Path('/usr/local/go/bin/go'),'build','-trimpath','-o',binary,program],check=True)
        os.replace(binary,exe)
    finally:
        binary.unlink(missing_ok=True)
    return exe


def write_tape(target, mapping, rows):
    # Only normalized output references go into this temporary kernel input.
    raw = {}
    with target.open('wb') as f:
        f.write(b'NPwins01'+pack('>I',len(mapping)))
        for key,ps in sorted(mapping.items()):
            f.write(pack('>I',len(key))+key+pack('>I',len(ps)))
            for position in ps:
                if position not in raw:
                    raw[position] = TreeHash.leaf(rows[position])
                f.write(pack('>Q',position)+raw[position])
    return len(raw)


def original_maps(posts, dates, pins):
    updates = [[] for _ in dates]
    for key,positions in posts.items():
        peaks, n = [],0
        for p in positions:
            v,j = leaf(p),n
            while j & 1:
                v = TreeHash.join(peaks.pop(),v)
                j >>= 1
            peaks.append(v)
            n += 1
            e = bisect_left(dates,p+1)
            if n == len(positions) or positions[n] >= dates[e]:
                updates[e].append((key,VALUE.pack(0,0,n,fold(peaks))))
    writer = LiveVIndex()
    for e,change in enumerate(updates,1):
        require(writer.publish(change) == pins[e], 'stateful replay differs from a native historical pin')
    return sum(map(len,updates))


def scaled(case, core, repeats):
    os.sched_setaffinity(0,{core})
    start,wall,subprocess_cpu = process_time(),perf_counter(),children_cpu()
    source,dates,rows,tree,posts,signed,pins = load(case)
    groups = original_maps(posts,dates,pins)
    db,old = ExternalAudit(source,existing=True),Original(source,True)
    raw_file = PAGE_AREA/'go-4096-1024-256/original-source' if case == 'go' else source.parent
    try:
        guard = verify_service(case,Points(old,original=True),db,dates,pins,rows,tree,posts,raw_file)
    finally:
        db.close()
        old.close()
    source_cpu = process_time()-start
    source_wall,child_cpu = perf_counter()-wall,children_cpu()-subprocess_cpu
    exe = native_binary()
    tape = OUT/(case+'.np')
    unique_raw = write_tape(tape,posts,rows)
    report = {'rolling':[],'shifted':[]}
    common = None
    for sample in range(repeats):
        for mode in (('rolling','shifted') if sample%2 == 0 else ('shifted','rolling')):
            before = children_cpu()
            raw = json.loads(run([exe,mode,tape],capture_output=True,check=True).stdout)
            stable = {k:raw[k] for k in ('Keys','Atoms','PeakOccurrences','Answers','Joins','ExplicitEntries','Identity')}
            common = stable if common is None else common
            require(common == stable and raw['Joins'] == raw['Answers']-raw['Atoms'], 'different fully enumerated native content')
            report[mode].append(dict(seconds=raw['Seconds'],process_cpu=children_cpu()-before,
                                     additional_ref_slots=raw['PeakExtraRefs']))
    frequency = list(map(len,posts.values()))
    require(common['Answers'] == sum(n*(n+1)//2 for n in frequency) and
            common['ExplicitEntries'] == sum(n*(n+1)*(n+2)//6 for n in frequency),'wrong chronological scope')
    save_report(OUT/(case+'-all.json'),dict(raw_records=len(rows),signed_raw_size=signed,source_cpu=source_cpu,
                source_child_cpu=child_cpu, source_wall=source_wall,
                source_role='Existing operator-signed original raw history, exact approved chronological Wasm, '
                'all prior native digest pins recomputed, local test VIndex issuer checked on its recorded responses.',
                native_calendar=dates,distinct_raw_positions=unique_raw,native_groups=groups,stock=guard,core=core,
                kernel_input_bytes=tape.stat().st_size,common=common,methods=report))
    print(case,common,report,flush=True)


def chronological_go(core):
    os.sched_setaffinity(0,{core})
    source,dates,rows,tree,expected,signed,pins = load('go49152')
    _,trust,_,wasm,vm,_ = config('go')
    require(sha256(wasm.read_bytes()).digest() == trust.policy, 'wrong chronological policy')
    writers,peaks,finger = {},{},{}
    index = LiveVIndex()
    before, wall, children = process_time(),perf_counter(),children_cpu()
    answers = 0
    with policy(vm,wasm,trust.policy) as project:
        first = 0
        for epoch,end in enumerate(dates,1):
            changed = set()
            for a in range(first,end,128):
                group = rows[a:min(a+128,end)]
                mapped = project(group)
                require(len(mapped) == len(group),'missing original event')
                for p,(raw,names) in enumerate(zip(group,mapped,strict=True),a):
                    true_raw = TreeHash.leaf(raw)
                    for key in sorted(set(names)):
                        if key not in writers:
                            writers[key],peaks[key],finger[key] = AllEndingRanges(),[],sha256()
                        state,pending = writers[key],peaks[key]
                        require(expected[key][state.size] == p, 'live stateful emission differs from certified replay')
                        h,j = leaf(p),state.size
                        while j & 1:
                            h,j = TreeHash.join(pending.pop(),h), j >> 1
                        pending.append(h)
                        issued = state.append(atom(p,true_raw))
                        answers += len(issued)-1
                        for i in range(1,len(issued)):
                            finger[key].update(issued[i].encode())
                        del issued
                        changed.add(key)
            updates = [(k,VALUE.pack(0,0,writers[k].size,fold(peaks[k]))) for k in changed]
            require(index.publish(updates) == pins[epoch], 'true chronological source yielded another historical map')
            first = end
    require(set(writers) == set(expected) and all(s.size == len(expected[k]) for k,s in writers.items()),
            'incomplete final normalized relation')
    result = sha256(b'NPbykey1'+pack('>I',len(writers)))
    for k in sorted(writers):
        result.update(pack('>I',len(k))+k+pack('>I',writers[k].size)+finger[k].digest())
    elapsed = dict(parent=process_time()-before,child=children_cpu()-children,wall=perf_counter()-wall)
    # The comparison consumes the other ordering of the already authenticated same occurrence relation.
    binary = native_binary()
    tape = OUT/'live-go49152.np'
    write_tape(tape,expected,rows)
    compiled = json.loads(run([binary,'shifted-keywise',tape],
                              capture_output=True,check=True).stdout)
    require(result.hexdigest() == compiled['Identity'] and answers == compiled['Answers'], 'different cross-key result enumeration')
    db,old = ExternalAudit(source,existing=True), Original(source,True)
    try:
        stock = verify_service('go49152',Points(old,original=True),db,dates,pins,rows,tree,expected,source.parent)
    finally:
        db.close()
        old.close()
    save_report(OUT/'go49152-chronological.json',dict(source_signed_size=signed, original_rows=len(rows), all_actual_dates=len(dates),
                  policy=trust.policy.hex(), portable_answers=answers, normalized_occurrences=sum(s.size for s in writers.values()),
                  current_raw_mapper_and_native_hash_cpu=elapsed, permanent_online_ref_slots=sum(sum(map(len,s.levels)) for s in writers.values()),
                  per_key_fingerprint_states=len(finger), largest_streamed_row=max(s.size for s in writers.values()),
                  same_output_fingerprint=result.hexdigest(), grouped_control=compiled,stock=stock))


def counter():
    vm = Path('tmp/full-vm-prefix-2026-11-21')
    corpus = Path('tmp/checkpoint-boundaries-2026-11-19/sabre128.json')
    verifier = Path(__file__).with_name('ct_public_prefix.py').resolve()
    sample = load_sample(corpus.read_bytes(),verifier,'sabre')
    path = Path('tmp/scoped-vm-source-2026-11-22/service/counter/genesis.json')
    evidence = json.loads(path.read_bytes())
    states = [View.decode(bytes.fromhex(x)) for x in evidence['views']]
    policy_id = bytes.fromhex(evidence['policy'])
    wasm = vm/'counter.wasm'
    reader = Path('tmp/ct-semantic-vm-2026-11-18/reader-policy')
    require(sha256(wasm.read_bytes()).digest() == policy_id and [s.size for s in states] == [1,3,8],
            'changed stateful application binding')
    origin = original_heads(SimpleNamespace(corpus=corpus,ct_log='sabre',verifier=verifier),sample,states)
    service = checkpoint.Archive(evidence['mode'],policy_id,Random(637),raw_view=(sample.tree,sample.rows))
    labels, altered, verified = [],0,0
    fingerprints = []
    classifications = EndpointClasses(sha256(b'counter/externally-audited-source'+policy_id).digest())
    past, contents = {},{}
    with policy(reader,wasm,policy_id) as machine:
        for state in states:
            first,end = service.state.size,state.size
            records = sample.slice(first,end)
            names = [machine([record])[0] for record in records]
            with policy(reader,wasm,policy_id) as reset:
                fresh = [reset([record])[0] for record in records]
            altered += int(fresh != names)
            frame, normalized = manifest.make(policy_id, first, records, names)
            service.ingest(frame,normalized,frame.statement(),stride=1)
            require(service.state == state.logical,'original stateful checkpoint not reproduced')
            for i,keys in enumerate(names,first):
                classifications.append(i,keys)
            labels.extend(names)
            keys = sorted({v for group in labels for v in group}|{b'absent-canonical-range.example.'})
            covers,queries = {},[]
            for key in keys:
                packet = cold.encode(service,end,key,0,end,False)
                hits = cold.read(service.p,evidence['mode'],state.logical,end,state.raw,key,0,end,False,packet)
                covers[key] = Coverage([(0,end,hits)])
                for hi in range(end+1):
                    for lo in range(hi+1):
                        for last in (False,True):
                            queries.append([0,end,state.raw,key,lo,hi,last,state.mapping])
            compiled = compile_windows(covers,queries)
            ids,_ = content_roots(compiled)
            classes = classifications.answers(compiled)
            transcript = sha256()
            for item,view,root,identity in zip(queries,compiled,ids,classes,strict=True):
                _,_,_,k,lo,hi,last,_ = item
                wanted = tuple((p,sample.rows[p]) for p in range(lo,hi) if k in labels[p])
                require(tuple(view) == (wanted[-1:] if last else wanted),'new view misunderstood a stateful key')
                keyed = tuple(p for p,_ in view)
                require(past.setdefault(keyed,identity) == identity and contents.setdefault(identity,keyed) == keyed,
                        'source-scoped identity incorrectly changed after the original stateful release')
                transcript.update(b'\0' if root is None else b'\1'+root.encode())
                verified += 1
            fingerprints.append(transcript.hexdigest())
    require(altered,'test application did not exercise persistent policy state')
    save_report(OUT/'counter.json',dict(original=origin,policy=policy_id.hex(),dates=[s.size for s in states],
                source_digest=sha256(path.read_bytes()).hexdigest(),different_if_restarted=altered,
                full_latest_empty_views=verified,content_fingerprints=fingerprints,
                distinct_including_empty=len(contents),stable_class_runs=classifications.census()[1]))
    print('counter',verified,altered,flush=True)


if __name__ == '__main__':
    opt = argparse.ArgumentParser()
    opt.add_argument('case',choices=('go','go49152','sabre','argon','counter','live-go49152'))
    opt.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    opt.add_argument('--repeats',type=int,default=2)
    args = opt.parse_args()
    if args.case == 'counter':
        counter()
    elif args.case == 'live-go49152':
        chronological_go(args.core)
    else:
        require(args.repeats > 0,'invalid repetition count')
        scaled(args.case,args.core,args.repeats)
