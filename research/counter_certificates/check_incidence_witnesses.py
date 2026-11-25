"""Replay genuine source records into an experimental Ed25519 or ML-DSA log with independent ordered witnesses."""

import argparse
from collections import Counter,defaultdict
from contextlib import ExitStack
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter,process_time_ns

from bench_incidence_directory import OUT as DIR,queries
from carry_splice_reader import unpack
from check_carry_splice_source import compress
from check_catalog_splice_source import OUT as RAW,collect
from check_ct_certified_service import policy as projector
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from incidence_source import publisher
from incidence_witnesses import SUITES,attest,context,entry,initial,read,receipt_hash,statement,verify_head
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path
from vindex_external_audit import SourceValues


OUT = Path('tmp/pq-incidence-quorum-2026-11-25')


def reject(f):
    try:
        f()
    except ValueError:
        return
    raise ValueError('accepted an inconsistent or unapproved local quorum statement')


def row_groups(raw_values,names,base):
    by = defaultdict(list)
    require(len(raw_values)==len(names),'mapper lost a real input')
    for i,(body,ks) in enumerate(zip(raw_values,names,strict=True),base):
        h = TreeHash.leaf(body)
        for k in sorted(set(ks)):
            by[k].append((i,h))
    return sorted(by.items())


def issue(case,suite,layout):
    name = case+('144' if case == 'go' else '464')
    rows,original,dates,_,licensed,mapper,source = collect(name)
    _,_,_,wasm,driver,_ = config(case)
    require(sha256(wasm.read_bytes()).digest()==mapper,'wrong approved raw interpreter')
    scheme = SUITES[suite]()
    operator = scheme.new_key()
    roster = [scheme.new_key() for _ in range(4)]
    trust = [suite,b'ATS-local-incidence/'+name.encode(),mapper,layout,operator[0],[p for p,_ in roster]]
    ctx = context(trust)
    true_pins = decode((DIR/name/(layout+'.pins')).read_bytes())
    leader = publisher(layout)
    log = Directory(TreeHash,True)
    previous = initial(ctx)
    certs,snaps = [],[]
    out = OUT/name/(suite.decode()+'-'+layout)
    out.mkdir(parents=True,exist_ok=True)
    audit_stats = Counter()
    with TemporaryDirectory() as tmp,ExitStack() as stack:
        witnesses = []
        for i in range(4):
            project = stack.enter_context(projector(driver,wasm,mapper))
            witnesses.append((Directory(TreeHash,False),Directory(TreeHash,False),publisher(layout),project,Path(tmp)/str(i)))
        start = 0
        for e,t in enumerate(dates,1):
            batch = rows[start:t]
            snap,_,_ = leader.append(row_groups(batch,licensed[start:t],start))
            require(snap.pin.fields() == true_pins[e-1],'changed original authenticated mapper output')
            raw = original.at(t).root
            record = entry(ctx,e,t,raw,snap.pin.fields())
            log.append_leaf(TreeHash.leaf(record))
            msg = statement(ctx,previous,e,t,raw,log.root())
            sig = scheme.sign(operator[1],msg)
            votes = []
            for i,(rv,hist,d,project,ledger) in enumerate(witnesses):
                begin = perf_counter()
                for body in batch:
                    rv.append_leaf(TreeHash.leaf(body))
                mapped = project(batch)
                independent,_,_ = d.append(row_groups(batch,mapped,start))
                r = rv.root()
                hist.append_leaf(TreeHash.leaf(entry(ctx,e,t,r,independent.pin.fields())))
                independently_checked = statement(ctx,previous,e,t,r,hist.root())
                audit_stats['four_replays_wall_s'] += perf_counter()-begin
                v = attest(scheme,operator[0],roster[i][1],ledger,ctx,independently_checked,msg,sig)
                require(attest(scheme,operator[0],roster[i][1],ledger,ctx,independently_checked,msg,sig)==v,
                        'reopened witness failed to recover its installed vote')
                votes.append([i,v])
            selected = [p for p in votes if p[0] != e%4]
            packet = [msg,sig,selected]
            require(verify_head(trust,packet)[1:] == (e,t,raw,log.root()),'invalid portable quorum')
            certs.append(packet);snaps.append(snap)
            previous = receipt_hash(msg)
            start = t
        e = len(certs)
        real = certs[-1]
        fake = decode(real[0]);fake[-1] = bytes(32);wrong = encode(fake);signature = scheme.sign(operator[1],wrong)
        db = witnesses[0][-1]
        reject(lambda:attest(scheme,operator[0],roster[0][1],db,ctx,real[0],wrong,signature))
        reject(lambda:attest(scheme,operator[0],roster[0][1],db,ctx,wrong,wrong,signature))
        skipped = statement(ctx,previous,e+2,dates[-1]+2,bytes(32),bytes(32))
        reject(lambda:attest(scheme,operator[0],roster[0][1],db,ctx,skipped,skipped,scheme.sign(operator[1],skipped)))
        reject(lambda:verify_head(trust,[*real[:2],real[2][:2]]))
        reject(lambda:verify_head(trust,[*real[:2],[real[2][0],*real[2][:2]]]))
        other = deepcopy(trust);other[1] += b'-another'
        reject(lambda:verify_head(other,real))
        durable = sum(w[-1].stat().st_size for w in witnesses)
    rawdb = SourceValues(RAW/name,existing=True)
    try:
        asks = list(queries(rows,original,dates,licensed,rawdb))
    finally:
        rawdb.close()
    current = certs[-1]
    cold,held,history_words = 0,0,0
    expected = []
    questions,packets = [],[]
    from incidence_query import serve
    from adaptive_incidence import serve as mixed_serve
    for ie,t,k,lo,hi,last,ps,records,sides in asks:
        s = snaps[ie]
        if layout == 'frequency':
            w,found = serve(leader,s,t,k,lo,hi,latest=last)
        else:
            candidates,found = mixed_serve(leader,s,t,k,lo,hi,latest=last)
            w = min((v for _,v in candidates),key=len)
        require(found == ps,'different requested historical positions')
        root = original.at(t).root
        q = [ie+1,t,root,k,lo,hi,last,True]
        path = list(inclusion_path(log.at(len(certs)),ie))
        packet = [current,s.pin.fields(),path,w,records,sides]
        wire,_ = compress(packet)
        require(read(trust,q,unpack(wire)) == list(zip(ps,records)),'wrong authenticated old rows')
        cold += len(wire)
        held += len(compress(packet[1:])[0])
        history_words += len(path)
        questions.append(q);packets.append(packet)
        expected.append(sha256(encode(list(zip(ps,records)))).digest())
    (out/'trust').write_bytes(encode(trust))
    (out/'heads').write_bytes(encode(certs))
    (out/'queries').write_bytes(encode([questions,packets]))
    recovered = subprocess.check_output([sys.executable,__file__,'--read',str(out)])
    require(decode(recovered) == expected,'independent quorum client failed')
    timings = []
    for _ in range(9):
        before = process_time_ns()
        for c in certs:
            verify_head(trust,c)
        timings.append((process_time_ns()-before)/(1000*len(certs)))
    result = dict(case=name,layout=layout,suite=suite.decode(),epochs=len(certs),four_witnesses=True,quorum=3,
                  enrolled_public_key_bytes=len(operator[0])+sum(len(k) for k,_ in roster),
                  raw_signature_bytes=scheme.sig_bytes,witness_signatures_bytes=3*scheme.sig_bytes,
                  signed_epoch_file_bytes=(out/'heads').stat().st_size,four_local_durable_ledger_bytes=durable,
                  independent_raw_rows_replayed=4*len(rows),source_capture=source,**audit_stats,
                  matched_queries=len(asks),complete_cold_bytes=cold,held_latest_response_bytes=held,
                  historical_inclusion_words=history_words,verify_four_signature_median_us=median(timings),
                  actual_queries_sha256=sha256(encode(expected)).hexdigest(),negative_checks=6)
    save_report(out/'report.json',result)
    print(name,layout,suite.decode(),len(certs),result['complete_cold_bytes'],result['verify_four_signature_median_us'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',nargs='?',choices=['sabre','go'])
    cli.add_argument('--read',type=Path)
    cli.add_argument('--layout',choices=['frequency','adaptive-1'],default='adaptive-1')
    args = cli.parse_args()
    if args.read:
        trust = decode((args.read/'trust').read_bytes())
        queries0,packets = decode((args.read/'queries').read_bytes())
        sys.stdout.buffer.write(encode([sha256(encode(read(trust,q,w))).digest() for q,w in zip(queries0,packets,strict=True)]))
    else:
        require(args.case is not None,'missing raw sample')
        for suite in SUITES:
            issue(args.case,suite,args.layout)
