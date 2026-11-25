"""Price causal posting-block directories, their old cuts and complete held-root queries on original signed inputs."""

import argparse
from bisect import bisect_left
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
from math import log2
from pathlib import Path
from time import process_time
from types import SimpleNamespace

from catalog_returned_runs import produce,receive
from catalog_splice_epoch import untouched
from catalog_splice_storage import Archive,IssuedWriter,Writer
from check_carry_splice_source import archive_input,compress
from check_catalog_splice_source import OUT as PRIOR, collect
from check_matched_vindex_pages import save_report
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from ordered_catalog_receipt import digest
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from posting_block_catalog import advance,old_cut,verify_epoch
from vindex_external_audit import SourceValues
from vindex_history import verify_raw_records


OUT = Path('tmp/one-level-posting-blocks-2026-11-25')


def old_layout(folder,method,raw,st):
    trust,events = decode((folder/(method+'.audit')).read_bytes())
    identity = sha256(encode([trust[:3],[v[0][0] for v in events]])).digest()
    bank = Archive(folder/'common',folder/(method+'.rows'),identity,raw_digest=raw)
    st.callback(bank.close)
    return method,bank,[decode(v[0][0])[4:] for v in events]


def windows(folder,path,identity,table,rows,posts,counts,method,
            controls=('published-splice','published-perfect','published-patricia')):
    hot = counts.most_common(1)[0][0]
    rare = min(counts,key=lambda k:(counts[k],k))
    mid = min(counts,key=lambda k:(abs(counts[k]-3),k))
    keys = list(dict.fromkeys([hot,rare,mid,b'!!ats-splice-absent!!']))
    results,answer_rows = {},[]
    with ExitStack() as st:
        source = SourceValues(folder,existing=True)
        st.callback(source.close)
        def raw_hash(p):
            return source.subroot(p,1)
        bank = Archive(folder/'common',path,identity,raw_digest=raw_hash)
        st.callback(bank.close)
        arms = [(method,bank,table),*[old_layout(folder,mode,raw_hash,st) for mode in controls]]
        for epoch in sorted({(len(table)-1)*i//9 for i in range(10)}):
            t,root,n,_ = table[epoch]
            for k in keys:
                for lo,hi,last in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)):
                    ps = posts.get(k,[])
                    expected = ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                    if last:
                        expected = expected[-1:]
                    records = [source.rows(p) if rows is None else rows[p] for p in expected]
                    want = [(p,raw_hash(p)) for p in expected]
                    hashes = tuple(TreeHash.leaf(v) for v in records)
                    require(list(zip(expected,hashes)) == want,'different archived original record')
                    sides = raw_sides(SimpleNamespace(n=t,root=root,subroot=source.subroot),
                                      expected,dict(zip(expected,records))) if records else b''
                    if records:
                        verify_raw_records(t,root,tuple(expected),tuple(records),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
                    answer_rows.append([len(records),sha256(encode([expected,hashes])).digest()])
                    for mode,archive,issued in arms:
                        require(issued[epoch][:3] == [t,root,n],'comparator used different source or calendar')
                        peaks = archive.query().peaks(n)
                        packet = produce(peaks,k,lo,hi,last,expected,mode)
                        require(receive(issued[epoch][3],k,lo,hi,last,packet,hashes) == want,
                                'historical proof missed or fabricated original occurrences')
                        wire,_ = compress([packet,records,sides])
                        results.setdefault(mode,Counter()).update(queries=1,complete_held_bytes=len(wire),
                                                                  directory_cbor_bytes=len(packet),returned=len(expected))
    return dict(arms={k:dict(v) for k,v in results.items()},answers=sha256(encode(answer_rows)).hexdigest())


def local_windows(case):
    folder = PRIOR/case
    local = Path('tmp/local-one-height-2026-11-25')/case
    posts,_ = archive_input(folder)
    counts = Counter({k:len(posts[k]) for k in sorted(posts,key=lambda k:(posts[k][0],k))})
    meta = json.loads((local/'report.json').read_bytes())
    pins = decode((local/'authorized.cbor').read_bytes())
    result = windows(folder,local/'issued.rows',bytes.fromhex(meta['catalogue_identity']),pins,None,
                     posts,counts,'local-cap1',controls=())
    paired = json.loads((OUT/'reuse'/case/'report.json').read_bytes())['windows']
    require(result['answers'] == paired['answers'],'different genuine returned rows or request schedule')
    save_report(local/'matched-held.json',result)
    print(case,result['arms']['local-cap1'],flush=True)


def run(case,reuse):
    rows,raw,dates,labels,verified,policy,auth = collect(case)
    method = 'reused-posting-block' if reuse else 'posting-block'
    folder,out = PRIOR/case,(OUT/'reuse'/case if reuse else OUT/case)
    out.mkdir(parents=True,exist_ok=True)
    posts,old_dates = archive_input(folder)
    require(old_dates == list(dates),'different actual publication schedule')
    leaves,calendar = [],[]
    dates_set = set(dates)
    for p,(group,checked) in enumerate(zip(labels,verified,strict=True)):
        ks = sorted(set(group))
        require(ks == sorted(set(checked)),'different authorized source mapper')
        h = TreeHash.leaf(rows[p])
        leaves.extend(leaf(k,p,h) for k in ks)
        if p+1 in dates_set:
            calendar.append((p+1,len(leaves)))
    full,issued = Writer(leaves),IssuedWriter(leaves)
    counts,independent = Counter(),Counter()
    frequency = Counter(v.head.lo[0] for v in leaves)
    require(frequency == {k:len(ps) for k,ps in posts.items()},'different stored source frequencies')
    peaks,pins,table,steps = [],[],[],[]
    slack = Counter()
    def closed(cell):
        h = cell.root.head
        slack[h.height-(h.n-1).bit_length()] += 1
        full.catalogue(None,None,cell.root,None)
    base = 0
    for t,n in calendar:
        cut = old_cut(peaks[untouched(base,n-base):])
        new = leaves[base:n]
        start = process_time()
        peaks,delta,work = advance(peaks,counts,new,closed,reuse=reuse)
        build_time = process_time()-start
        claim = [digest(v.root) for v in peaks]
        start = process_time()
        pins,changed,checks = verify_epoch(base,pins,independent,new,cut,claim,reuse=reuse)
        audit_time = process_time()-start
        require(delta == changed and work == checks,'old cut did not give the same new authorized roots')
        counts.update(delta)
        independent.update(changed)
        issued.issue(n,[v.root for v in peaks])
        table.append([t,raw.at(t).root,n,pins])
        steps.append(dict(t=t,n=n,native_old_cut=len(cut),compressed_old_cut=len(compress(cut)[0]),
                          compile_including_archival_cpu_s=build_time,audit_cpu_s=audit_time,**work))
        base = n
    tag = b'ATS-posting-blocks-reuse' if reuse else b'ATS-posting-blocks'
    identity = sha256(encode([tag,case,policy,table])).digest()
    fullpath,issuedpath = out/'full.rows',out/'issued.rows'
    full.write(fullpath,identity)
    issued.write(issuedpath,identity)
    require(counts == independent == frequency and set(slack) <= {0,1},'inconsistent final retained counts or height')
    controls = {}
    for mode in ('perfect','splice','avl-batched','patricia','published-perfect','published-splice','published-patricia'):
        d = json.loads((folder/(mode+'.json')).read_bytes())
        controls[mode] = {k:d[k] for k in ('nodes','auxiliary_bytes','heights_of_final_peaks')}
    entropy = sum(f*log2(len(leaves)/f) for f in counts.values())/len(leaves)
    report = dict(case=case,method=method,raw=len(rows),occurrences=len(leaves),keys=len(counts),entropy_bits_per_occurrence=entropy,
                  calendar=len(calendar),full_nodes=len(full.a),full_bytes=fullpath.stat().st_size,
                  issued_nodes=len(issued.a),issued_bytes=issuedpath.stat().st_size,issued_root_table=len(encode(table)),
                  counts_key_and_int_cbor=len(encode(sorted(counts.items()))),slack_all_internal_cells=dict(slack),
                  released_roots=identity.hex(),source=auth,controls=controls,steps=steps,
                  totals=dict(sum((Counter(s) for s in steps),Counter())))
    report['windows'] = windows(folder,issuedpath,identity,table,rows,posts,counts,method)
    (out/'authorized.cbor').write_bytes(encode(table))
    save_report(out/'report.json',report)
    print(case,report['full_nodes'],report['issued_nodes'],report['issued_bytes'],report['slack_all_internal_cells'],
          {k:x['complete_held_bytes'] for k,x in report['windows']['arms'].items()},flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    group = cli.add_mutually_exclusive_group()
    group.add_argument('--reuse',action='store_true')
    group.add_argument('--local-windows',action='store_true')
    cli.add_argument('cases',nargs='+',choices=('go144','sabre464','go','go49152','sabre','argon'))
    args = cli.parse_args()
    for case in args.cases:
        if args.local_windows:
            local_windows(case)
        else:
            run(case,args.reuse)
