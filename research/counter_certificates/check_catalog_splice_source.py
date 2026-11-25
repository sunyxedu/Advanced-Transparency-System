"""Replay approved Go/CT original rows, audit each catalogue merge, and serve detached old windows."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time
from types import SimpleNamespace

import zstandard

from bench_split_native_service import opened
from catalog_splice_epoch import publish, verify, peak_sizes
from catalog_splice_storage import Archive, IssuedWriter, SingleWriter, Writer, write_common
from check_causal_native_archive import authority
from check_ct_certified_service import policy
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_signed_native_hard import raw_sides
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import digest, query_packet, verify_query
from ordered_catalog_splice import leaf
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import SourceValues
from vindex_history import verify_raw_records


OUT = Path('tmp/ordered-catalog-splice-2026-11-25')
ZIP = zstandard.ZstdCompressor(level=3)
MODES = ('splice','perfect','patricia','cartesian','avl','avl-runs','avl-batched')
DIRECT = tuple('published-'+m for m in MODES)
SINGLE = tuple('single-'+m for m in MODES if m != 'perfect')+('single-cap2','single-cap4')


def collect(case):
    small = case in ('go144','sabre464')
    origin = 'go' if case.startswith('go') else 'sabre' if case.startswith('sabre') else 'argon'
    _,trust,_,wasm,driver,note = config('go' if origin == 'go' else 'sabre')
    if small:
        end = 144 if origin == 'go' else 464
        d = build_case(origin,end,verified=True)
        rows,raw,dates,labels = d.raw,d.tree,[v.size for v in d.views['ordinary'][1:]],d.labels
        capture = Path('tmp/large-original-source-2026-11-22')/origin/str(end)
        source = capture/'published'/str(len(dates))/'source.receipt'
        auth = dict(actual_source_receipt_bytes=source.stat().st_size,actual_raw_signature_link=len(encode(d.signature)),
                    additional_BI_BG2_controls={k:v.stat().st_size for k,v in d.receipts.items()})
    else:
        _,dates,rows,raw,posts,size,_ = load(case)
        sig,_,_,_ = authority(case,dates)
        authenticated = authenticate_raw(origin,len(rows),raw.at(len(rows)).root,sig,note)
        require(authenticated == size, 'actual original signed source size differs')
        labels = [[] for _ in rows]
        for k,ps in posts.items():
            for p in ps:
                labels[p].append(k)
        auth = dict(external_signed_size=size,actual_raw_signature_link=len(encode(sig)))
    verified = []
    start = process_time()
    require(sha256(wasm.read_bytes()).digest() == trust.policy,'unexpected stateful source program')
    with policy(driver,wasm,trust.policy) as execute:
        for p in range(0,len(rows),128):
            verified.extend(execute(rows[p:p+128]))
    require(len(verified) == len(rows) and all(set(a) == set(b) for a,b in zip(labels,verified,strict=True)),
            'independent stateful raw execution and claimed original rows differ')
    auth.update(additional_WASM_replay_cpu_seconds=process_time()-start,wasm_bytes=wasm.stat().st_size)
    return rows,raw,dates,labels,verified,trust.policy,auth


def raw_files(out,rows,digests,root):
    files = ('raw.frames','raw.offsets','raw.perfect')
    with TemporaryDirectory(dir=out,prefix='.source-') as name:
        pending = Path(name)
        with (pending/'raw.frames').open('wb') as f:
            store = SourceValues(pending)
            try:
                for body,d in zip(rows,digests,strict=True):
                    store.append(f.tell(),d)
                    f.write(pack('>I',len(body))+body)
                require(store.root() == root, 'physical input store has a different original root')
            finally:
                store.close()
        for f in files:
            os.replace(pending/f,out/f)
    return sum((out/f).stat().st_size for f in files)


def read_query(trust,request,packet):
    origin,mode,policy_hash,key = trust
    asked,k,lo,hi,latest = request
    msg,signature,cut,records,rawproof = decode(packet)
    require(Ed25519().verify(key,msg,signature), 'unapproved derived checkpoint')
    tag,source,layout,wasm,t,raw,n,pins = decode(msg)
    require(tag == b'CAT-local-release-01' and (source,layout,wasm,t) == (origin,mode,policy_hash,asked)
            and len(pins) == (int(n != 0) if mode.startswith(b'single-') else len(peak_sizes(n)))
            and 0 <= lo <= hi <= asked, 'unrelated requested source or date')
    if cut and decode(cut)[0] == b'CAT-run1':
        from catalog_returned_runs import receive
        hits = receive(pins,k,lo,hi,latest,cut,tuple(map(TreeHash.leaf,records)))
    else:
        hits = verify_query(pins,k,lo,hi,cut,latest=latest)
    ps = tuple(p for p,_ in hits)
    require(len(records) == len(hits) and all(d == TreeHash.leaf(r) for (_,d),r in zip(hits,records,strict=True))
            and type(rawproof) is bytes and len(rawproof)%32 == 0, 'wrong original bodies or raw proof')
    if ps:
        words = tuple(rawproof[i:i+32] for i in range(0,len(rawproof),32))
        verify_raw_records(t,raw,ps,tuple(records),words)
    else:
        require(not rawproof,'unused raw proof')
    return ps


def arm(case,mode,data,base):
    rows,raw,dates,labels,verified,mapper,auth = data
    leaves,oracle,counts,calendar,raw_size,common_bytes,raw_hashes = base
    output = OUT/case
    direct = mode in DIRECT or mode in SINGLE
    if mode in SINGLE:
        from single_catalog_splice import publish as issue_catalogues, verify as audit_catalogues
        ids = SingleWriter(leaves)
    elif direct:
        from issued_catalog_splice import publish as issue_catalogues, verify as audit_catalogues
        ids = IssuedWriter(leaves)
    else:
        issue_catalogues,audit_catalogues = publish,verify
        ids = Writer(leaves)
    sign = Ed25519()
    pub,secret = sign.new_key()
    trust = [case.encode(),mode.encode(),mapper,pub]
    old = []
    accepted = []
    start = verifier_cpu = issuer_cpu = 0
    costs = Counter()
    releases,packets,signed = [],[],[]
    for t,n in calendar:
        begin = process_time()
        if direct:
            old,receipt,info = issue_catalogues(old,leaves[start:n],mode)
            ids.issue(n,old)
        else:
            old,receipt,info = issue_catalogues(old,leaves[start:n],mode,finished=ids.catalogue)
        claimed = [digest(v) for v in old]
        issuer_cpu += process_time()-begin
        msg = encode([b'CAT-local-release-01',*trust[:3],t,raw.at(t).root,n,claimed])
        seal = sign.sign(secret,msg)
        require(sign.verify(pub,msg,seal),'new local signature failed')
        begin = process_time()
        accepted,joins = audit_catalogues(start,accepted,oracle[start:n],receipt,mode,claimed=claimed)
        verifier_cpu += process_time()-begin
        require(joins == info['joins'],'issuer and cold auditor used different native catalogue geometry')
        info.update(normalized=n-start,receipt_bytes=len(receipt),zstd_bytes=len(ZIP.compress(receipt)) if receipt else 0,
                    heads_bytes=len(msg)+len(seal))
        costs.update(info)
        packets.append(receipt)
        signed.append((msg,seal))
        releases.append(info)
        start = n
    identity = sha256(encode([trust[:3],[m for m,_ in signed]])).digest()
    path = output/(mode+'.rows')
    sections = ids.write(path,identity)
    require(sum(sections.values()) == path.stat().st_size,'invalid physical catalogue price')
    (output/(mode+'.audit')).write_bytes(encode([trust,list(zip(signed,packets,strict=True))]))
    hot = counts.most_common(1)[0][0]
    rare = min(counts,key=lambda k:(counts[k],k))
    middle = min(counts,key=lambda k:(abs(counts[k]-3),k))
    absence = b'!!ats-splice-absent!!'
    require(absence not in counts, 'test absence key collides with the genuine source')
    selected = sorted({(len(dates)-1)*i//9 for i in range(10)})
    observations = Counter()
    samples = []
    with ExitStack() as st:
        source = opened(st,SourceValues(output,existing=True))
        bank = opened(st,Archive(output/'common',path,identity,raw_digest=lambda p:source.subroot(p,1)))
        for e in selected:
            t,n = calendar[e]
            for k in dict.fromkeys([hot,rare,middle,absence]):
                for lo,hi,latest in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)):
                    q = bank.query()
                    begin = process_time()
                    roots = q.peaks(n)
                    cut = query_packet(roots,k,lo,hi,latest=latest)
                    observations['catalogue_sender_us'] += int(1e6*(process_time()-begin))
                    ps = [p for p in range(lo,hi) if k in labels[p]]
                    if latest:
                        ps = ps[-1:]
                    records = [source.rows(p) for p in ps]
                    original = SimpleNamespace(n=t,root=raw.at(t).root,subroot=source.subroot)
                    sides = raw_sides(original,ps,dict(zip(ps,records,strict=True))) if ps else b''
                    request = [t,k,lo,hi,latest]
                    wire = encode([*signed[e],cut,records,sides])
                    require(tuple(ps) == read_query(trust,request,wire),'public historical window did not verify')
                    observations.update(queries=1,returned=len(ps),raw_body_bytes=sum(map(len,records)),raw_side_bytes=len(sides),
                                        catalogue_wire=len(cut),complete_bytes=len(wire),
                                        complete_zstd_bytes=len(ZIP.compress(wire)),catalogue_nodes_read=len(q.objects))
                    if e == selected[-1] and k in (middle,absence) and (lo,hi,latest) == (0,t,False):
                        samples.append([request,wire])
    fixture = [output/(mode+ext) for ext in ('.trust','.requests','.client')]
    for file,obj in zip(fixture,(trust,[r for r,_ in samples],[w for _,w in samples]),strict=True):
        file.write_bytes(encode(obj))
    checked = json.loads(subprocess.check_output([sys.executable,__file__,'--client',*map(str,fixture)]))
    require(checked == [sum(middle in z for z in labels),0], 'detached source answers differ')
    return dict(mode=mode,raw=len(rows),occurrences=len(leaves),distinct_names=len(counts),issuances=len(calendar),
                heights_of_final_peaks=[v.head.height for v in old],nodes=len(ids.a),full_catalogue_nodes=ids.explicit,
                auxiliary_bytes=path.stat().st_size,sections=sections,shared_input_files=raw_size,
                shared_leaf_addressing=common_bytes,issuer_cpu=issuer_cpu,checker_cpu=verifier_cpu,
                signed_clock_bytes=sum(len(m)+len(s) for m,s in signed),directory_with_source_bytes=raw_size+common_bytes+path.stat().st_size,
                matched=dict(observations),audits=dict(costs),largest_epoch_old_pieces=max(z['old_pieces'] for z in releases),
                all_certificates_zstd=len(ZIP.compress(encode(packets))),external_source=auth,detached=checked)


def run(case,modes):
    data = collect(case)
    rows,raw,dates,labels,verified,mapper,auth = data
    output = OUT/case
    output.mkdir(parents=True,exist_ok=True)
    hs = [TreeHash.leaf(r) for r in rows]
    raw_size = raw_files(output,rows,hs,raw.at(len(rows)).root)
    def normalize(tags):
        return [leaf(k,p,hs[p]) for p,group in enumerate(tags) for k in sorted(set(group))]
    leaves,oracle = normalize(labels),normalize(verified)
    counts = Counter(v.head.lo[0] for v in leaves)
    prefix = [0]
    for tags in labels:
        prefix.append(prefix[-1]+len(set(tags)))
    calendar = [(t,prefix[t]) for t in dates]
    common = write_common(output/'common',leaves,hs,calendar,embed_raw=False)
    base = leaves,oracle,counts,calendar,raw_size,sum(common.values()),hs
    for mode in modes:
        out = arm(case,mode,data,base)
        save_report(output/(mode+'.json'),out)
        print(case,mode,out['nodes'],out['auxiliary_bytes'],out['audits']['zstd_bytes'],out['checker_cpu'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--case',choices=('go144','sabre464','go','go49152','sabre','argon'))
    cli.add_argument('--client',type=Path,nargs=3)
    cli.add_argument('--modes',choices=MODES+DIRECT+SINGLE,nargs='+',default=MODES)
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    a = cli.parse_args()
    if a.client:
        trust,requests,samples = [decode(p.read_bytes()) for p in a.client]
        print(json.dumps([len(read_query(trust,r,w)) for r,w in zip(requests,samples,strict=True)]))
    else:
        require(a.case is not None,'missing original source')
        os.sched_setaffinity(0,{a.core})
        run(a.case,a.modes)
