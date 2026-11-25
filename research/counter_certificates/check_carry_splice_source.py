"""Cold original CARRY authority for every actual published-splice release, without a mapper or intermediary key."""

import argparse
from bisect import bisect_left
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import zstandard

import carry_splice_reader as verifier
from catalog_splice_storage import Archive, COMMON
from check_catalog_splice_source import OUT as ORIGINAL
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_signed_native_hard import raw_sides
from external_prefix_caps import decode, encode
from monotone_graph import Reader
from ordered_catalog_receipt import query_packet
from packed_digit_runs import require
from shared_manifest_source import TAG, _payload
from rfc_source_batch import aligned_widths
from vindex_cold_public import encode_increasing
from vindex_dated_storage import _Sections
from vindex_external_audit import SourceValues


OUT = Path('tmp/carry-splice-source-2026-11-25')
REG = Path('tmp/large-original-source-2026-11-22')
CODE = verifier.CODE
Z3 = zstandard.ZstdCompressor(level=3)
Z19 = zstandard.ZstdCompressor(level=19)


def compress(body):
    raw = encode(body)
    candidates = [b'N'+raw,b'Z'+Z3.compress(raw),b'Z'+Z19.compress(raw)]
    return min(candidates,key=len),dict(cbor=len(raw)+1,zstd3=len(candidates[1]),zstd19=len(candidates[2]))


def detached(wire, config, request, operation):
    with TemporaryDirectory() as tmp:
        local = Path(tmp)
        if operation not in ('warm','resident'):
            (local/'trust').write_bytes(encode(config))
        (local/'request').write_bytes(encode(request))
        result = run([sys.executable,Path(verifier.__file__).resolve(),operation],input=wire,capture_output=True,cwd=tmp)
    if result.returncode:
        raise ValueError(result.stderr.decode()[-650:])
    return json.loads(result.stdout)


def archive_input(folder):
    common = _Sections(folder/'common',(COMMON,),mapped=True,meter=False)
    try:
        total,end,_ = common.config
        loc,n, *_ = common.tables['names']
        offsets = [common.number('offset',i) for i in range(common.tables['offset'][2])]
        require(offsets[0] == 0 and offsets[-1] == n,'wrong archived name table')
        keys = [common.take(loc+a,b-a) for a,b in zip(offsets,offsets[1:])]
        require(keys == sorted(set(keys)),'incorrect archived name order')
        ps = {k:[] for k in keys}
        for i in range(total):
            ps[keys[common.number('keys',i)]].append(common.number('positions',i))
        dates = [common.number('raw_dates',i) for i in range(common.tables['raw_dates'][2])]
        require(dates[-1] == end,'incorrect native ending size')
        return ps,dates
    finally:
        common.close()


def negative_checks(base, requests, pins, cuts, config):
    rejected = []
    for label in ('original_receipt','unsigned_literal_name','occurrence_owner','mapped_hash','raw_tile',
                  'original_origin','operator_signature','returned_body','proposed_root','old_transition'):
        changed = deepcopy(base)
        claimed = deepcopy(pins)
        mode = 'compile'
        signed,frames,columns,words,bodies = changed[2]
        if label == 'original_receipt':
            m = bytearray(changed[1])
            m[-1] ^= 1
            changed[1] = bytes(m)
        elif label == 'unsigned_literal_name':
            known = {r[1] for r in requests}
            i = next(i for i,(k,_) in enumerate(columns) if k not in known)
            columns[i][0] = b'!!unlicensed-catalogue-substitution!!'
            columns.sort()
        elif label == 'occurrence_owner':
            known = {r[1] for r in requests}
            a = next(i for i,(k,_) in enumerate(columns) if k not in known)
            b = next(i for i,(k,ps) in enumerate(columns) if k not in known and ps != columns[a][1])
            columns[a][1],columns[b][1] = columns[b][1],columns[a][1]
        elif label == 'mapped_hash':
            changed[2][3] = bytes([words[0]^1])+words[1:]
        elif label == 'raw_tile':
            at = next(i for i,(_,x) in enumerate(frames) if x)
            v = frames[at][1]
            frames[at][1] = bytes([v[0]^1])+v[1:]
        elif label == 'original_origin':
            signed[2] = bytes(32)
        elif label == 'operator_signature':
            if isinstance(signed[0],dict):
                signed[0]['tree_head_signature'] = signed[0]['tree_head_signature'][:-8]
            else:
                signed[0] = signed[0][:-8]
        elif label == 'returned_body':
            bodies[0] += b'x'
        elif label == 'proposed_root':
            claimed[-1][3][-1] = bytes(32)
        else:
            mode = 'cuts'
            changed[3] = deepcopy(cuts)
            i = next(i for i,v in enumerate(changed[3]) if v)
            v = changed[3][i]
            changed[3][i] = v[:-1]+bytes([v[-1]^1])
        try:
            detached(compress(changed)[0],config,[requests,claimed],mode)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError('false source or root accepted: '+label)
    return rejected


def assets(case):
    n = 144 if case == 'go' else 464
    name = case+str(n)
    folder = ORIGINAL/name
    source = REG/case/str(n)
    _,trust,_,_,_,note = config(case)
    host = Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    config_wire = [astuple(trust),str(host.resolve()),str(note.resolve())]
    names,dates = archive_input(folder)
    receipt = (source/'published'/str(len(dates))/'source.receipt').read_bytes()
    signature = decode((source/'signed').read_bytes())
    r = Reader((source/'normalized').read_bytes())
    require(r.take(8) == TAG,'wrong retained original frame codec')
    frames = []
    for base,end in zip([0,*dates[:-1]],dates,strict=True):
        m = _payload(r,trust.policy,base,r.number(4),r.number(4))
        require(m.base+m.count == end, 'incorrect stored release')
        frames.append([end,b''.join(m.roots)])
    r.done()
    publication,events = decode((folder/'published-splice.audit').read_bytes())
    pins,oldcuts,messages = [],[],[]
    for e,((message,_ignored_signature),cut) in enumerate(events):
        tag,origin,mode,policy,t,raw,count,heads = decode(message)
        require((tag,origin,mode,policy,t) == (b'CAT-local-release-01',name.encode(),b'published-splice',trust.policy,dates[e]),
                'different proposed publication')
        pins.append([t,raw,count,heads])
        oldcuts.append(cut)
        messages.append(message)
    require(len(pins) == len(dates), 'missing proposed historical roots')
    identity = sha256(encode([publication[:3],messages])).digest()
    return name,folder,config_wire,names,dates,receipt,signature,frames,pins,oldcuts,identity


def run_case(case):
    name,folder,cfg,ps,dates,receipt,signed,frames,pins,cuts,identity = assets(case)
    out = OUT/name
    out.mkdir(parents=True,exist_ok=True)
    original = decode((folder/'published-splice.requests').read_bytes())
    prior = [decode(x) for x in decode((folder/'published-splice.client').read_bytes())]
    frequencies = sorted(ps,key=lambda k:(-len(ps[k]),k))
    keys = [frequencies[0],frequencies[len(frequencies)//2],frequencies[-1],b'!!ats-splice-absent!!']
    historical = [[t,k,a,b,last] for t in dates for k in keys
                  for a,b,last in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False))]
    full = [[dates[-1],k,0,dates[-1],False] for k in sorted(ps)]
    columns = [[k,encode_increasing(v)] for k,v in ps.items()]
    all_positions = sorted({p for positions in ps.values() for p in positions})
    supplied = []
    start = 0
    for end,source_tiles in frames:
        words = []
        for i,width in enumerate(aligned_widths(start,end)):
            after = start+width
            if bisect_left(all_positions,after)-bisect_left(all_positions,start) != width:
                words.append(source_tiles[i*32:i*32+32])
            start = after
        supplied.append([end,b''.join(words)])
    report = dict(held_pins=sha256(encode(pins)).hexdigest(),frames=len(frames),receipt_bytes=len(receipt),
                  receipt_sha256=sha256(receipt).hexdigest(),signed_link_cbor=len(encode(signed)),
                  original_raw_tiles=sum(len(t[1])//32 for t in frames),supplied_raw_tiles=sum(len(t[1])//32 for t in supplied),cases={})
    with ExitStack() as st:
        raw = SourceValues(folder,existing=True)
        st.callback(raw.close)
        catalog = Archive(folder/'common',folder/'published-splice.rows',identity,raw_digest=lambda p:raw.subroot(p,1))
        st.callback(catalog.close)
        hashes = {p:raw.subroot(p,1) for p in all_positions}
        for cohort,questions in [('stored',original),('history',historical),('full',full)]:
            hits = []
            for _,k,lo,hi,last in questions:
                values = ps.get(k,[])
                a,b = bisect_left(values,lo),bisect_left(values,hi)
                hits.append(values[b-1:b] if last and a<b else values[a:b])
            kept = sorted({p for row in hits for p in row})
            bodies = {p:raw.rows(p) for p in kept}
            gold = [[len(row),sha256(encode([(p,bodies[p]) for p in row])).hexdigest()] for row in hits]
            remaining = b''.join(hashes[p] for p in all_positions if p not in bodies)
            source = [signed,supplied,columns,remaining,[bodies[p] for p in kept]]
            base = [CODE,receipt,source,None,[]]
            common,tariff = compress(base)
            (out/(cohort+'.cold')).write_bytes(common)
            (out/(cohort+'.requests')).write_bytes(encode([questions,pins]))
            reader,compile = [detached(common,cfg,[questions,pins if mode == 'compile' else None],mode)
                              for mode in ('filter','compile')]
            require(reader['responses'] == compile['responses'] == gold and
                    compile['roots_sha256'] == report['held_pins'],'wrong CARRY authorized historical state or raw answer')
            if cohort == 'stored':
                unpinned = detached(common,cfg,[questions,None],'compile')
                registered = decode(bytes.fromhex(unpinned['authenticated_roots']))
                require(registered == pins,'root enrollment depended on an asserted local publication')
                (out/'authorized-roots.cbor').write_bytes(encode(registered))
                report['enrolled_root_table_cbor'] = len(encode(registered))
                resident = decode(bytes.fromhex(reader['retained_relation']))
                (out/'authorized-relation.cbor').write_bytes(encode(resident))
            proof = []
            at = {r[0]:r for r in pins}
            for q,row in zip(questions,hits,strict=True):
                t,k,lo,hi,last = q
                _,raw_root,count,_ = at[t]
                cur = catalog.query()
                native = query_packet(cur.peaks(count),k,lo,hi,latest=last)
                sides = raw_sides(SimpleNamespace(n=t,root=raw_root,subroot=raw.subroot),row,
                                  {p:bodies[p] for p in row}) if row else b''
                proof.append([native,sides])
            if cohort == 'stored':
                for (native,sides),packet,row in zip(proof,prior,hits,strict=True):
                    require(native == packet[2] and sides == packet[4] and packet[3] == [bodies[p] for p in row],
                            'recompiled opening differs from preserved independent old packet')
            cuts_wire,price_cuts = compress([CODE,receipt,source,cuts,[]])
            verified = detached(cuts_wire,cfg,[questions,pins],'cuts')
            require(verified['responses'] == gold and verified['roots_sha256'] == report['held_pins'],
                    'wrong stateless splice transition')
            with_proofs,price_windows = compress([CODE,receipt,source,cuts,proof])
            complete = detached(with_proofs,cfg,[questions,pins],'cuts')
            require(complete['responses'] == gold and complete['opened_existing'] == len(questions),
                    'wrong historical native opening')
            warm,warm_price = compress([b'CSwarm01',[bodies[p] for p in kept],proof])
            require(detached(warm,None,[questions,registered],'warm') == gold, 'standalone retained-root opening differs')
            body_only, _ = compress([b'CSbody01',[bodies[p] for p in kept]])
            require(detached(body_only,None,[questions,resident],'resident') == gold,'retained complete-manifest control differs')
            if cohort == 'stored':
                (out/'stored-splice-openings.cold').write_bytes(with_proofs)
                report['rejected'] = negative_checks(base,questions,pins,cuts,cfg)
                report['retained_full_relation_cbor'] = len(encode(resident))
                (out/'stored.warm').write_bytes(warm)
            report['cases'][cohort] = dict(queries=len(questions),distinct_returned=len(kept),outputs=sum(map(len,hits)),
                body_bytes=sum(map(len,bodies.values())),missing_hash_words=len(remaining)//32,
                query_only_cbor_bytes=len(encode([questions,None])),requests_with_optional_claims_cbor=len(encode([questions,pins])),
                identical_filter_or_compile_wire=len(common),wire_compressions=tariff, cut_wire=len(cuts_wire),
                cuts_compressions=price_cuts, cuts_and_windows_wire=len(with_proofs), windows_compressions=price_windows,
                warm_after_just_roots=len(warm), warm_compressions=warm_price,warm_body_only_if_whole_relation_retained=len(body_only),
                source_fields=reader['source_cost'], expected_signed_size=reader['signed_size'],
                source_wall=reader['source_wall'],filter_cpu=reader['query_and_directories_cpu'],
                compile_cpu=compile['query_and_directories_cpu'],cut_cpu=verified['query_and_directories_cpu'],
                catalogue_joins=compile['catalogue_joins'],stateless_cut_joins=verified['catalogue_joins'],
                exact_answer_sha256=sha256(encode(gold)).hexdigest())
        all_raw = [raw.rows(i) for i in range(dates[-1])]
        # Only price the exact original input, without re-executing the stateful mapper.
        from shared_window_genesis import record_tape, records as unpack_tape
        baselines = {}
        for identity_needed in (False,True):
            options = [compress([b'CSgen001',receipt if identity_needed else None,signed,dates,layout,
                                 record_tape(all_raw,layout)])[0] for layout in range(3)]
            for packet in options:
                _,paid,link,calendar,layout,tape = verifier.unpack(packet)
                require((paid,link,calendar) == (receipt if identity_needed else None,signed,dates) and
                        list(unpack_tape(tape,layout,dates[-1])) == all_raw,
                        'raw replay comparator lost original inputs')
            baselines['raw_and_carry' if identity_needed else 'raw_only'] = min(map(len,options))
        report['raw_stream_prices_without_mapper_execution'] = baselines
    save_report(out/'report.json',report)
    return report


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',choices=('go','sabre'))
    args = cli.parse_args()
    result = run_case(args.case)
    print(args.case,result['held_pins'],[(k,v['identical_filter_or_compile_wire']) for k,v in result['cases'].items()])
