"""Compare two pinned local signature suites on replayed raw, map, and historical opening bytes."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time_ns

from bench_split_native_service import opened
from check_bounded_native_service import OUT as CONTROLS
from check_causal_native_archive import mapped
from check_ct_certified_service import policy
from check_matched_vindex_pages import CASES, save_report
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIDE
from check_version_page_service import batches, load
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode, decode
from live_vindex_release import LiveVIndex
from native_bounded_custody import Cache
from native_bounded_proof import prove, ordinary
from online_posting_sql import Store
from packed_digit_runs import require
from rank_page_batches import Ed25519, MLDSA44
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency, verify_inclusion
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_history import Opening, verify_positions


OUT = Path('tmp/native-pq-checkpoints-2026-11-24')
SUITES = {'ed': Ed25519, 'ml44': MLDSA44}


def statements(origin, mapper, head):
    size, raw, root = head
    return (encode([b'ats-local-raw-v1',origin,size,raw]),
            encode([b'ats-local-vindex-v1',origin,mapper,size,raw,root]))


def read(trust_file, request_file, archive_file):
    suite,origin,mapper,keys = decode(trust_file.read_bytes())
    sign = SUITES[suite.decode()]()
    required = decode(request_file.read_bytes())
    heads,requests = decode(archive_file.read_bytes())
    require(len(keys) == 2 and keys[0] != keys[1], 'local authorities must be independently pinned')
    prior, prior_root = 0,TreeHash.empty
    pins = {}
    signature_bytes = elapsed = 0
    for head,sigs,path in heads:
        size,raw,root = head
        require(size > prior and len(sigs) == 2, 'unordered local release or missing signer')
        messages = statements(origin,mapper,head)
        begin = process_time_ns()
        approved = all(sign.verify(k,m,s) for k,m,s in zip(keys,messages,sigs,strict=True))
        elapsed += process_time_ns()-begin
        require(approved, 'local origin or mapper signature failed')
        verify_consistency(prior,size,prior_root,raw,tuple(path))
        prior,prior_root = size,raw
        pins[size] = raw,root
        signature_bytes += sum(map(len,sigs))
    require(len(requests) == len(required), 'incomplete historical responses')
    windows = hits = points = 0
    checked = sha256()
    for (size,ks,expected_windows),(point,answers) in zip(required,requests,strict=True):
        raw,root = pins[size]
        native,view,_ = ordinary(root,ks,point)
        checked.update(native)
        points += len(ks)
        require([x[:4] for x in answers] == expected_windows, 'wrong historical window requested')
        for k,lo,hi,latest,proof,records in answers:
            op = None if proof is None else Opening(proof[0],tuple(proof[1]),proof[2],tuple(proof[3]),proof[4])
            pos = verify_positions(view.lookup(k),0,size,lo,hi,latest,op)
            require(list(pos) == [z[0] for z in records], 'incomplete original key history')
            for p,body,path in records:
                verify_inclusion(size,p,TreeHash.leaf(body),raw,tuple(path))
            windows += 1
            hits += len(records)
    last,sigs,_ = heads[-1]
    changed = statements(origin+b'.wrong',mapper,last)
    require(all(not sign.verify(k,m,s) for k,m,s in zip(keys,changed,sigs,strict=True)), 'origin substitution accepted')
    require(not sign.verify(keys[1],statements(origin,bytes(32),last)[1],sigs[1]), 'unapproved mapping accepted')
    return dict(heads=len(heads),points=points,windows=windows,returned_rows=hits,public_key_bytes=sum(map(len,keys)),
                signature_bytes=signature_bytes,cold_calendar_verify_pair_us=elapsed/(1000*len(heads)),
                recovered_native_sha256=checked.hexdigest())


def bench_signatures(dest):
    jobs, samples = {},{}
    calendar = None
    for suite,cls in SUITES.items():
        name,origin,mapper,keys = decode((dest/(suite+'-trust.cbor')).read_bytes())
        sign = cls()
        heads,_ = decode((dest/(suite+'-archive.cbor')).read_bytes())
        indices = sorted({(len(heads)-1)*i//63 for i in range(64)})
        cases = [heads[i] for i in indices]
        messages = [statements(origin,mapper,h) for h,_,_ in cases]
        require(name == suite.encode() and (calendar is None or messages == calendar),
                'signature benchmark compared different statements')
        calendar = messages
        trials = [(k,m,s) for ms,(_,ss,_) in zip(messages,cases,strict=True)
                  for k,m,s in zip(keys,ms,ss,strict=True)]
        def verify(f=sign.verify, items=trials):
            return all(f(k,m,s) for k,m,s in items)
        require(verify(), 'invalid warm-up signatures')
        jobs[suite],samples[suite] = verify,[]
    order = list(SUITES)
    rng = Random(4134)
    for _ in range(9):
        rng.shuffle(order)
        for suite in order:
            begin = process_time_ns()
            ok = jobs[suite]()
            elapsed = process_time_ns()-begin
            require(ok, 'invalid timed signatures')
            samples[suite].append(elapsed/(1000*len(calendar)))
    result = {s:dict(pair_us=median(x),samples=x) for s,x in samples.items()}
    save_report(dest/'warm-signature-CPU.json',dict(dates=len(calendar),rounds=9,measurements=result))
    return result


def issue(case):
    loc,dates,rows,source,posts,_,pins = load(case)
    _,trust,_,wasm,driver,_ = config('go' if case in ('go','go49152') else 'sabre')
    require(sha256(wasm.read_bytes()).digest() == trust.policy, 'different approved program')
    origin = ('ats-local-checkpoint-experiment/'+case).encode()
    raw = Directory(TreeHash,True)
    live = LiveVIndex()
    heads = []
    with TemporaryDirectory() as work, ExitStack() as st:
        store = opened(st,Store(Path(work)/'posting.db',build=True))
        project = st.enter_context(policy(driver,wasm,trust.policy))
        old = 0
        for e,t in enumerate(dates,1):
            updates = mapped(rows[old:t],project,old,raw)
            root = live.publish(store.publish(old,t,updates))
            require(root == pins[e] and raw.root() == source.at(t).root, 'independent raw or WASM replay differs')
            heads.append(([t,raw.root(),root],list(consistency_path(raw.at(t),old))))
            old = t
    folder = SIDE/(case+'-16')
    template = decode((folder/'native.packet').read_bytes())
    issued = sorted({x[0] for x in template[5]+template[6]})
    candidates = batches(dates,posts,9217)
    chosen = [candidates[(len(candidates)-1)*i//31] for i in range(32)]
    required, payloads = [],[]
    h = NativePlan(loc)
    with ExitStack() as st:
        db = opened(st,Archive(folder,loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        cache = opened(st,Cache(CONTROLS/case/'1-mixed',h.identity))
        for e,ks,windows in [(e,ks,[]) for e,ks in chosen]+[(len(dates),issued,template[6])]:
            point, work = prove(db,e,ks,cache)
            require(work['fresh_joins'] <= len(ks), 'local issuer exceeds point budget')
            required.append([dates[e-1],ks,[x[:4] for x in windows]])
            payloads.append([point,windows])
    dest = OUT/case
    dest.mkdir(parents=True,exist_ok=True)
    asks = dest/'requests.cbor'
    asks.write_bytes(encode(required))
    summary = {}
    for suite,cls in SUITES.items():
        sign = cls()
        kp = [sign.new_key(),sign.new_key()]
        trust_file = dest/(suite+'-trust.cbor')
        trust_file.write_bytes(encode([suite.encode(),origin,trust.policy,[k for k,_ in kp]]))
        issued_heads = []
        begin = process_time_ns()
        for head,path in heads:
            msgs = statements(origin,trust.policy,head)
            sigs = [sign.sign(sk,m) for (_,sk),m in zip(kp,msgs,strict=True)]
            issued_heads.append([head,sigs,path])
        signing = (process_time_ns()-begin)/(1000*len(heads))
        wire = dest/(suite+'-archive.cbor')
        wire.write_bytes(encode([issued_heads,payloads]))
        detached = subprocess.check_output([sys.executable,__file__,'--read',str(trust_file),str(asks),str(wire)])
        summary[suite] = dict(json.loads(detached), signing_pair_and_framing_us=signing, actual_bytes=wire.stat().st_size)
    require(summary['ed']['recovered_native_sha256'] == summary['ml44']['recovered_native_sha256'],
            'signature suites disagree on original point proofs')
    save_report(dest/'summary.json',dict(case=case,replayed_raw_records=len(rows),mapper=trust.policy.hex(),modes=summary))
    bench_signatures(dest)
    print(case,summary,flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--read',type=Path,nargs=3)
    mode.add_argument('--issue',choices=CASES)
    mode.add_argument('--bench',choices=CASES)
    args = cli.parse_args()
    if args.read:
        print(json.dumps(read(*args.read)))
    elif args.bench:
        print(json.dumps(bench_signatures(OUT/args.bench)))
    else:
        issue(args.issue)
