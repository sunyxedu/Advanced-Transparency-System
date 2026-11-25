"""Recheck every original CT/Go issuance in a fresh receiver with a previously retained 32-byte digest."""

import argparse
from bisect import bisect_left
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import rolling_carry_catalog as roll
from carry_splice_source import directories, source
from catalog_splice_storage import Archive
from check_carry_splice_source import REG, assets, compress
from check_matched_vindex_pages import save_report
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import query_packet
from ordered_catalog_splice import leaf
from posting_block_catalog import advance,prove_from_roots
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path
from rfc_source_batch import aligned_widths
from source_public_sample import load
from vindex_cold_public import encode_increasing
from vindex_external_audit import SourceValues


OUT = Path('tmp/rolling-carry-catalog-2026-11-25')


def receipt_for(case,i,end):
    path = REG/case/str(end)/'published'/str(i)/'source.receipt'
    if not path.exists():
        path = Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(i)/'source.receipt'
    return path


def detached(cfg,held,wire):
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'trust'
        path.write_bytes(encode(cfg))
        result = subprocess.run([sys.executable,Path(roll.__file__).resolve(),path,held.hex()],
                                input=wire,cwd=tmp,capture_output=True)
    if result.returncode:
        raise ValueError(result.stderr.decode()[-800:])
    return decode(result.stdout)


def opening(start,end,names,digests):
    columns,covered = [],set()
    for k,ps in names.items():
        values = ps[bisect_left(ps,start):bisect_left(ps,end)]
        if values:
            columns.append([k,encode_increasing(values)])
            covered.update(values)
    positions = sorted(covered)
    return columns,positions,b''.join(digests[p] for p in positions)


def opaque_tiles(start,end,covered,tiles):
    data = bytearray()
    widths = aligned_widths(start,end)
    require(len(tiles) == 32*len(widths),'different source tile table')
    for i,width in enumerate(widths):
        if bisect_left(covered,start+width)-bisect_left(covered,start) != width:
            data.extend(tiles[i*32:i*32+32])
        start += width
    return bytes(data)


def historical(state,held,cfg,history,pins,names,catalog,raw,read_tag):
    requests,openings,positions,gold = [],[],set(),[]
    entries = [[i,p,list(inclusion_path(history.at(len(pins)),i))] for i,p in enumerate(pins)]
    for t,raw_root,n,_ in pins:
        common = max(sorted(names),key=lambda k:bisect_left(names[k],t))
        cur = catalog.query()
        peaks = cur.peaks(n)
        for k,lo,hi,last in ((common,0,t,False),(common,t//2,t,False),(common,0,t,True),
                             (b'!!ats-splice-absent!!',0,t,False),(common,t//2,t//2,False)):
            ps = names.get(k,[])
            hits = ps[bisect_left(ps,lo):bisect_left(ps,hi)]
            if last:
                hits = hits[-1:]
            bodies = {p:raw.rows(p) for p in hits}
            cut = query_packet(peaks,k,lo,hi,latest=last)
            sides = raw_sides(SimpleNamespace(n=t,root=raw_root,subroot=raw.subroot),hits,bodies) if hits else b''
            requests.append([t,k,lo,hi,last])
            openings.append([cut,sides])
            positions.update(hits)
            gold.append([len(hits),sha256(encode(list(bodies.items()))).digest()])
    packet = [read_tag,state,requests,entries,openings,
              [raw.rows(p) for p in sorted(positions)]]
    wire,_ = compress(packet)
    require(detached(cfg,held,wire) == gold,'wrong historical answer under the final retained digest')
    return packet,dict(queries=len(requests),returned=sum(r[0] for r in gold),distinct_raw=len(positions),
                       response_with_requests_bytes=len(wire),old_entries_and_paths_cbor=len(encode(entries)),
                       answers_sha256=sha256(encode(gold)).hexdigest())


def rejected(cfg,held,step,final,last_reads):
    def damaged(v):
        return bytes([v[0]^1])+v[1:]
    changes = []
    for label in ('held digest','old history fringe','source receipt','mapped name','raw leaf','old catalogue cut','raw signed path'):
        pin,parts = held,deepcopy(step)
        if label == 'held digest':
            pin = damaged(pin)
        elif label == 'old history fringe':
            parts[1][-1][-1] = damaged(parts[1][-1][-1])
        elif label == 'source receipt':
            parts[2] = damaged(parts[2])
        elif label == 'mapped name':
            parts[4][0][0] = b'!!substituted-literal!!'
            parts[4].sort()
        elif label == 'raw leaf':
            parts[5] = damaged(parts[5])
        elif label == 'old catalogue cut':
            parts[7] = damaged(parts[7])
        else:
            parts[8][3][0] = damaged(parts[8][3][0])
        changes.append((label,pin,parts))
    for label in ('historic epoch ordinal','historic root','returned raw bytes'):
        parts = deepcopy(last_reads)
        if label == 'historic epoch ordinal':
            parts[3][0][0] = 1
        elif label == 'historic root':
            parts[3][0][1][1] = damaged(parts[3][0][1][1])
        else:
            parts[5][-1] = damaged(parts[5][-1])
        changes.append((label,final,parts))
    for label,pin,parts in changes:
        try:
            detached(cfg,pin,compress(parts)[0])
        except ValueError:
            continue
        raise ValueError('accepted unrelated evidence for '+label)
    return [name for name,_,_ in changes]


def chronological(names,hashes,lo,hi):
    coordinates = []
    for k,ps in names.items():
        coordinates.extend((p,k) for p in ps[bisect_left(ps,lo):bisect_left(ps,hi)])
    return [leaf(k,p,hashes[p]) for p,k in sorted(coordinates)]


def bounded_replay(src,posting):
    cells,counts,table = [],Counter(),[]
    start = total = joins = 0
    for t,raw in zip(src.dates,src.raw_roots,strict=True):
        fresh = chronological(src.names,src.hashes,start,t)
        if posting:
            cells,delta,work = advance(cells,counts,fresh,reuse=True)
            counts.update(delta)
            joins += work['aligned_joins']+work['assembly_joins']
            roots = [v.root.head.digest for v in cells]
        else:
            from bench_one_level_publishers import local_minimum
            cells,work = local_minimum(cells,fresh)
            joins += work
            roots = [v.head.digest for v in cells]
        total += len(fresh)
        table.append([t,raw,total,roots])
        start = t
    return table,joins


def check(case,posting,local):
    name,folder,cfg,names,dates,_,signed,frames,pins,cuts,identity = assets(case)
    trust,host,note = Trust(*cfg[0]),cfg[1],cfg[2]
    sample_name = 'go49152' if case == 'go' else 'sabre8192'
    sample_file = Path('tmp/checkpoint-boundaries-2026-11-19')/(sample_name+'.json')
    verifier = Path('tmp/streaming-source-2026-11-19/public-go') if case == 'go' else Path(roll.__file__).with_name('ct_public_prefix.py')
    sample = load(sample_file.read_bytes(),verifier,ct_log=None if case == 'go' else case)
    sample_tree = sample.tree.at(signed[1])
    require(sample_tree.root == signed[2],'different published sample anchor')
    out = OUT/'posting-block'/name if posting else OUT/'local-cap'/name if local else OUT/name
    out.mkdir(parents=True,exist_ok=True)
    update_tag = b'CATpostdelta1' if posting else b'CATcapdelta1' if local else b'CATdelta1'
    layout = roll.UPDATES[update_tag]
    read_tag = next(tag for tag,mode in roll.READS.items() if mode == layout)
    state,scope = roll.genesis(),roll.context(trust,layout)
    held = roll.state_digest(scope,state)
    history = Directory(TreeHash,True)
    results,rebuild_frames = [],[]
    raw = SourceValues(folder,existing=True)
    rows_path = folder/'published-splice.rows'
    if posting:
        result = Path('tmp/one-level-posting-blocks-2026-11-25/reuse')/name
        pins = decode((result/'authorized.cbor').read_bytes())
        identity = sha256(encode([b'ATS-posting-blocks-reuse',name,trust.policy,pins])).digest()
        rows_path = result/'issued.rows'
    elif local:
        result = Path('tmp/local-one-height-2026-11-25')/name
        pins = decode((result/'authorized.cbor').read_bytes())
        identity = sha256(encode([b'ATS-local-cap-one',name,trust.policy,pins])).digest()
        rows_path = result/'issued.rows'
    catalog = Archive(folder/'common',rows_path,identity,raw_digest=lambda p:raw.subroot(p,1))
    cells,counts = [],Counter()
    try:
        mapped = {p for ps in names.values() for p in ps}
        hashes = {p:raw.subroot(p,1) for p in mapped}
        for i,(t,pin,(_,tiles),cut) in enumerate(zip(dates,pins,frames,cuts,strict=True)):
            receipt = receipt_for(case,i+1,t)
            proof = receipt.read_bytes()
            base = state[0]
            cols,covered,words = opening(base,t,names,hashes)
            opaque = opaque_tiles(base,t,covered,tiles)
            link = [*signed[:3],list(consistency_path(sample_tree,t)),*signed[4:]]
            if posting:
                fresh = chronological(names,hashes,base,t)
                cut = prove_from_roots(cells,fresh)
                cells,delta,_ = advance(cells,counts,fresh,reuse=True)
                counts.update(delta)
            elif local:
                from local_cap_catalog_epoch import publish
                cells,cut,_ = publish(cells,chronological(names,hashes,base,t))
            packet = [update_tag,state,proof,t,cols,words,opaque,cut,link]
            wire,codings = compress(packet)
            old = held
            held,state,entry,work = detached(cfg,old,wire)
            require(held == roll.state_digest(scope,state) and state[0] == t and
                    entry == roll.framed_entry(scope,*pin),'different authenticated rolling publication')
            history.append_leaf(TreeHash.leaf(entry))
            require(roll.fold(tuple(state[-1])) == history.at(i+1).root,'wrong retained epoch clock')
            (out/f'{i+1}.delta').write_bytes(wire)
            rebuild_frames.append([t,opaque])
            all_cols,_,all_words = opening(0,t,names,hashes)
            body = [link,rebuild_frames,all_cols,all_words,[]]
            rebuilt = source(trust,receipt,host,note,body,[])
            roots,rebuild_joins = bounded_replay(rebuilt,posting) if posting or local else directories(rebuilt)
            require(roots == pins[:i+1],'replayed original source derives other historical roots')
            full,full_codings = compress([b'CATcold1',proof,body])
            results.append(dict(t=t,rows=state[4],delta_bytes=len(wire),rebuild_bytes=len(full),
                                delta_formats=codings,rebuild_formats=full_codings,delta_cut=len(cut),
                                opened_old_state_cbor=len(encode(packet[1])),receipt=sha256(proof).hexdigest(),
                                new_words=len(covered),all_words=len(all_words)//32,rebuild_joins=rebuild_joins,**work))
        last_packet,q = historical(state,held,cfg,history,pins,names,catalog,raw,read_tag)
        negatives = rejected(cfg,old,packet,held,last_packet)
    finally:
        catalog.close()
        raw.close()
    report = dict(case=name,layout=layout.decode(),initial_held=roll.state_digest(scope,roll.genesis()).hex(),final_held=held.hex(),
                  held_digest_bytes=len(held),signed_anchor_size=signed[1],steps=results,historical=q,rejected=negatives,
                  per_issue_delta_bytes=sum(x['delta_bytes'] for x in results),
                  per_issue_rebuild_bytes=sum(x['rebuild_bytes'] for x in results),
                  terminal_cold_rebuild_bytes=results[-1]['rebuild_bytes'])
    save_report(out/'report.json',report)
    print(name,report['per_issue_delta_bytes'],report['per_issue_rebuild_bytes'],report['terminal_cold_rebuild_bytes'],
          q['queries'],len(negatives),flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    modes = cli.add_mutually_exclusive_group()
    modes.add_argument('--posting-blocks',action='store_true')
    modes.add_argument('--local-cap',action='store_true')
    cli.add_argument('case',choices=['sabre','go'])
    args = cli.parse_args()
    check(args.case,args.posting_blocks,args.local_cap)
