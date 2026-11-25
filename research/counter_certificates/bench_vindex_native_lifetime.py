"""Check original VIndex bytes and CPU from isolated packed lifetime-cache files, without a hidden hash table."""

import argparse
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
from statistics import median
from struct import Struct,iter_unpack,pack
from tempfile import TemporaryDirectory

import external_prefix_caps as cbor
from bench_vindex_dated_storage import Original,workload
from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_dated_storage import LARGE,OLD,LONG
from check_vindex_lifetime_cache import AREA,NAMES,snapshot_bits,available_inputs,RAW
from lifetime_cache_frontier import minimum_cache,missing_counts
from lifetime_query_chains import point_work
from packed_digit_runs import require
from refine_native_query_cache import verify_certificate
from vindex_cold_windows import authenticate_raw
from vindex_dated_plan import NativePlan
from vindex_dated_storage import _Sections,_rank
from vindex_external_audit import bit,verify_lookup
from vindex_lifetime_cache import MAGIC,native_lifetimes


OUT=Path('tmp/vindex-native-lifetime-proofs-2026-11-25')
MODES=('full','snapshots','minimum','global')
FIELDS='cpu_ns wall_ns native_joins_and_leaves fresh_leaves sha256_blocks cache_probes rank_child_decodes leaf_metadata cached_words posting_values point_depth dfs_depth proof_bytes'.split()
MEAS=Struct('>'+len(FIELDS)*'Q')
META='open_ns cpu_ns wall_ns max_dfs_depth max_path_nodes max_output_bytes allocated_dfs_bytes allocated_path_bytes allocated_output_bytes workspace_descriptor_bytes sha256_context_bytes request_fixture_bytes peak_rss_kib minor_faults major_faults decoded_shared_navigation_bytes decoded_selection_index_bytes'.split()


def link(source,path):
    if path.exists():
        require(os.path.samefile(source,path),'different pre-existing benchmark input')
    else:
        os.link(source,path)


def metric(vals):
    x=sorted(vals)
    def q(p,q):return x[(p*len(x)-1)//q] if x else 0
    return dict(n=len(x),total=sum(x),mean=sum(x)/len(x) if x else 0,median=median(x) if x else 0,p95=q(95,100),p99=q(99,100),max=q(1,1))


def native_queries(queries):
    return b'VLQuery1'+pack('>I',len(queries))+b''.join(pack('>BIH',kind,e,len(k))+k for kind,e,k in queries)


def origin_gold(case,dates,roots):
    if case!='go':
        items=[json.loads(r) for r in (OLD/NAMES[case]/'upstream.jsonl').read_text().splitlines()]
        out={}
        for e,r in enumerate(items):
            require(r['End']==([0,*dates][e]) and bytes.fromhex(r['Map'])==roots[e],'wrong original captured map')
            for q in r['Queries']:
                out[e,q['Key'].encode()]=(bytes.fromhex(q['Value']) if q['Found'] else None,b64decode(q['Proof'] or '',validate=True))
        return out
    heads=json.loads((LONG/'all-multi-independent.json').read_bytes())
    packets=json.loads((LONG/'all-multi-responses.json').read_bytes())
    out={}
    for e,(h,p) in enumerate(zip(heads,packets,strict=True),1):
        require(bytes.fromhex(h['map'])==roots[e],'different original signed map')
        for name,entry in p['Windows'].items():
            v,hash_bytes=h['lookups'][name]
            first=b64decode(entry['Keys'],validate=True).split(b'\n\n',1)[0].splitlines()[1]
            w=b'' if first==b'proof' else b64decode(first.removeprefix(b'proof '),validate=True)
            require(sha256(w).hexdigest()==hash_bytes,'different upstream keys response')
            out[e,name.encode()]=(None if v is None else bytes.fromhex(v),w)
    return out


def stage(case):
    target=OUT/case
    for name in ('routing','post','banks','oracle','runs'):
        (target/name).mkdir(parents=True,exist_ok=True)
    original=LARGE if case=='go' else OLD/NAMES[case]/'dated'
    plan=NativePlan(original)
    _,dates,raw_rows,raw,_,signed_size,roots=load(case)
    require(roots==plan.roots,'wrong old map calendar')
    origin='go' if case.startswith('go') else case
    sig,*_=authority(case,dates)
    require(authenticate_raw(origin,len(raw_rows),raw.at(len(raw_rows)).root,sig,
                             config('go' if origin=='go' else 'sabre')[-1])==signed_size,'original signature failed')
    public=origin_gold(case,dates,roots)
    available_inputs(plan,RAW/case)
    pins,rows,periods=native_lifetimes(plan);V=len(plan.hashes)
    active=missing_counts(periods,bytearray(len(rows)),plan.epochs);budget=[x//4 for x in active]
    folder=AREA/case
    frontier=json.loads((folder/'frontier.json').read_bytes());quarter=frontier['profiles']['quarter']
    prior=json.loads((folder/'query-refinement.json').read_bytes())
    cert=cbor.decode((folder/'query-cost-certificate.cbor').read_bytes())
    lower,actual=verify_certificate(case)
    require(cert[1]==plan.identity and lower==prior['flow_certified_lower'] and actual==prior['feasible'],'unverified selection certificate')
    masks={'full':bytearray([1])*len(rows),'minimum':minimum_cache(periods,budget),
           'snapshots':snapshot_bits(periods,quarter['snapshot_dates']),'global':cert[-1]}
    require(sum(masks['minimum'])==sum(masks['global'])==quarter['digest_words']
            and sum(masks['snapshots'])==quarter['snap_words'],'storage certificate cardinality failed')
    for f in ('common','rank-derived'):link(folder/f,target/'routing'/f)
    for f in ('keys','positions','perfect'):link(original/f,target/'post'/f)
    routing_bytes={s:(target/'routing'/s).stat().st_size for s in ('common','rank-derived')}
    shared_bytes={s:(target/'post'/s).stat().st_size for s in ('keys','positions','perfect')}
    q0=workload(NAMES[case]); queries=[(0,t,k) for t,k in q0]
    union={}
    verified={}; all_worst={}; estimated={};flags={}
    for mode,mask in masks.items():
        flag=bytearray(V)
        for i in pins:flag[i]=1
        for i,keep in zip(rows,mask,strict=True):flag[i]=keep
        flags[mode]=flag
        words=b''.join(h for h,keep in zip(plan.hashes,flag,strict=True) if keep)
        if mode=='full':
            (target/'banks'/'full').write_bytes(words)
        else:
            source=folder/('quarter-'+{'snapshots':'snapshots','minimum':'direct','global':'global'}[mode])
            physical=_Sections(source,(MAGIC,),mapped=True,meter=False)
            try:
                at,size=physical.tables['words'];index,span,*_=physical.tables['present']
                require(physical.config==[plan.identity,V] and physical.take(at,size)==words
                        and physical.take(index,span)==_rank(flag)[0], 'physical bank differs from the imported exact row-order mask')
            finally:physical.close()
            link(source,target/'banks'/mode)
        fresh=[0]*V
        for original_id in range(1,V+1):
            i=plan.id_by_old[original_id]
            if not flag[i]:
                fresh[i]=1+(sum(fresh[j] for j in plan.pairs[i]) if i<plan.branch_rows else 0)
        estimated[mode]=fresh
        all_worst[mode]=point_work(plan,{i for i,b in enumerate(flag) if b})
        verified[mode]=dict(variable_words=sum(mask),fixed_root_words=len(pins),all_bank_words=sum(flag),bytes=(target/'banks'/mode).stat().st_size)
    original_reader=Original(original,'mmap')
    keys=(original/'keys').read_bytes()
    try:
        for mode in MODES:
            for e,(_,_,_,i) in enumerate(all_worst[mode]):
                if i is None:continue
                site=plan.site_of[i]-len(plan.branch_starts);off=plan.key_offsets[site]
                n=int.from_bytes(keys[off:off+2],'big');name=keys[off+2:off+2+n]
                union.setdefault((e,name),[]).append(mode)
        for e,k in sorted(union):queries.append((1,e,k))
        for e in (0,1,plan.epochs):
            queries.append((2,e,b'!!missing-lifetime-proof!!'))
        reference=target/'oracle'/'all-replies'
        gold_hash=sha256(); ordinary_hash=sha256(); expected_work={m:[] for m in MODES}; lookup_ids={m:[] for m in MODES}
        record_types=Counter()
        with reference.open('wb') as dst:
            for qi,(kind,e,key) in enumerate(queries):
                val,proof,more=original_reader.lookup(e,key)
                verify_lookup(roots[e],key,val,proof)
                if kind==0:
                    require(public[e,key]==(val,proof),'genuine upstream wire differs for an ordinary lookup')
                    ordinary_hash.update(pack('>Q',len(proof))+proof)
                data=roots[e]+bytes([int(val is not None)])
                if val is not None:
                    require(more and more[-1]==val,'missing original return descriptors')
                    data+=val+pack('>QQQ',*more[:3])
                data+=pack('>I',len(proof))+proof;dst.write(data);gold_hash.update(data)
                record_types[str(kind)+('-hit' if val is not None else '-miss')]+=1
                handle=plan.root_ids[e]-1
                siblings=[]
                while 0<=handle<plan.branch_rows:
                    l,r=plan.pairs[handle]
                    if bit(key,plan.splits[plan.site_of[handle]]):handle=r;siblings.append(l)
                    else:handle=l;siblings.append(r)
                for mode in MODES:
                    requested=sum(estimated[mode][v] for v in siblings);expected_work[mode].append(requested)
                    if kind==1 and mode in union[e,key]:
                        require(requested==all_worst[mode][e][0],'mapped maximizer differs')
                        lookup_ids[mode].append(qi)
        require(ordinary_hash.hexdigest()==json.loads((folder/'cold-points.json').read_bytes())['proof_hash'],
                'ordinary queries differ from the prior native protocol')
    finally:original_reader.close()
    qs=target/'oracle'/'points';qs.write_bytes(native_queries(queries))
    for mode,v in expected_work.items():(target/'oracle'/(mode+'-hashes')).write_bytes(b''.join(pack('>I',x) for x in v))
    total_common=sum(routing_bytes.values())+sum(shared_bytes.values())
    for mode in MODES:
        v=verified[mode];v['complete_point_and_post_files']=total_common+v['bytes']
        v['with_original_raw_store']=v['complete_point_and_post_files']+sum(frontier['original_raw_archive'].values())
        d=all_worst[mode];v['theoretical_maximum_actual_point']=max(x[0] for x in d)
        v['theoretical_uniform_sum']=sum(x[1] for x in d);v['all_witness_query_indices']=lookup_ids[mode]
    report=dict(case=case,name=NAMES[case],original_rows=dates[-1],external_signed_size=signed_size,
                source_signature_and_bridge_bytes=len(cbor.encode(sig)),original_map_scope=plan.identity.hex(),epochs=plan.epochs,
                source_role='captured original VIndex map program over operator-signed input; the Go262144 index issuer is the local test issuer',
                branch_rows=plan.branch_rows,leaf_rows=len(plan.counts),common=routing_bytes,
                shared_names_positions_and_perfect_posts=shared_bytes,backing_original_raw=frontier['original_raw_archive'],
                source_original_keys_response_count=len(public),certificate_sha256=sha256((folder/'query-cost-certificate.cbor').read_bytes()).hexdigest(),
                selection_certificate_bounds=[lower,actual],mask_includes_only_rows_outside_fixed_root_pins=True,
                query_counts=dict(ordinary=len(q0),unique_maximizers=len(union),edge_cases=3),query_types=record_types,
                oracle_response_sha256=gold_hash.hexdigest(),ordinary_native_proof_hash=ordinary_hash.hexdigest(),modes=verified)
    (target/'manifest.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def physical_sections(target,report):
    table=_Sections(target/'routing'/'common',(b'VDmeta01',),mapped=True,meter=False)
    try:
        common=table.size
        posts=table.tables['nonperfect_values'][1]
    finally:table.close()
    return dict(public_routing_and_version_metadata=common-posts+(target/'routing'/'rank-derived').stat().st_size,
                common_nonperfect_original_posting_values=posts,
                original_key_literals=(target/'post'/'keys').stat().st_size,
                original_posting_position_arrays=(target/'post'/'positions').stat().st_size,
                original_native_posting_perfect_hashes=(target/'post'/'perfect').stat().st_size)


def audit_opens(case,binary,core,*,expanded=False):
    target=OUT/case
    one=target/'oracle'/'strace-query'
    item=next(iter(workload(NAMES[case])))
    one.write_bytes(native_queries([(0,*item)]))
    trace=target/'runs'/('file-opens-expanded.txt' if expanded else 'file-opens.txt')
    subprocess.run(['strace','-qq','-e','trace=openat','-o',trace,'taskset','-c',str(core),binary,
                    target/'routing',target/'post',target/'banks'/'global','selected-expanded' if expanded else 'selected',one,
                    target/'runs'/'strace.measure','-'],check=True,stdout=subprocess.DEVNULL)
    opened=[]
    for line in trace.read_text().splitlines():
        if str(target) not in line:continue
        name=line.split('"',2)[1]
        if 'O_WRONLY' not in line:opened.append(str(Path(name).relative_to(target)))
    expected={'routing/common','routing/rank-derived','banks/global','post/keys','post/positions','post/perfect','oracle/strace-query'}
    require(set(opened)==expected,'unaccounted native read-only input file')
    return sorted(expected)


def check(case,rounds,core,*,expanded=False,binary=None):
    target=OUT/case;report=json.loads((target/'manifest.json').read_bytes())
    digest=report['oracle_response_sha256']
    binary=binary or OUT/'lookup'
    suffix='-expanded' if expanded else ''
    ordinary=report['query_counts']['ordinary'];num=report['query_counts']['unique_maximizers']
    result={}
    for rep in range(rounds):
        offset=rep%len(MODES)
        for mode in MODES[offset:]+MODES[:offset]:
            dest=target/'runs'/(mode+suffix+'-'+str(rep));out=dest.with_suffix('.wire')
            times=dest.with_suffix('.measure')
            cmd=['taskset','-c',str(core),binary,target/'routing',target/'post',target/'banks'/mode,
                 ('full' if mode=='full' else 'selected')+suffix,target/'oracle'/'points',times,out if not rep else '-']
            observed=subprocess.check_output(cmd,text=True)
            run_meta=dict(zip(META,map(int,observed.split()),strict=True))
            if not rep:
                require(out.read_bytes()==(target/'oracle'/'all-replies').read_bytes()
                        and sha256(out.read_bytes()).hexdigest()==digest,'native getter or full original wire differs')
            measured=list(MEAS.iter_unpack(times.read_bytes()))
            expected=[v[0] for v in iter_unpack('>I',(target/'oracle'/(mode+'-hashes')).read_bytes())]
            require(len(measured)==len(expected) and all(row[2]==v for row,v in zip(measured,expected)),
                    'fresh hash work differs from the independent site-lifetime query recurrence')
            source_worst=report['modes'][mode]['all_witness_query_indices']
            require(max(measured[i][2] for i in source_worst)==report['modes'][mode]['theoretical_maximum_actual_point'],
                    'failed to attain all-old-root maximum')
            groups={'ordinary':measured[:ordinary],'all_maximizer_union':measured[ordinary:ordinary+num],
                    'each_date_own_maximizer':[measured[i] for i in source_worst]}
            data=result.setdefault(mode,{'repeats':[],'workloads':{}})
            data['repeats'].append(run_meta)
            for kind,records in groups.items():
                block=data['workloads'].setdefault(kind,{})
                for j,k in enumerate(FIELDS):
                    if rep and k not in ('wall_ns','cpu_ns'):continue
                    m=metric([r[j] for r in records])
                    if k in ('wall_ns','cpu_ns'):block.setdefault(k,[]).append(m)
                    else:block[k]=m
    for data in result.values():
        for cohort in data['workloads'].values():
            for name in ('cpu_ns','wall_ns'):
                trials=cohort.pop(name);cohort[name+'_all_trials']=trials
                cohort[name+'_median_trial']={k:median(m[k] for m in trials) for k in trials[0]}
    outcome=dict(case=case,rounds=rounds,pinned_cpu=core,source=report,returned_stream_sha256=digest,
                 shared_physical_breakdown=physical_sections(target,report),expanded=expanded,
                 read_only_input_file_trace=audit_opens(case,binary,core,expanded=expanded),binary_sha256=sha256(binary.read_bytes()).hexdigest(),
                 method_comparison='same C++20/OpenSSL SHA, direct mmap of existing immutable on-disk format, fresh process per method; page cache not flushed',
                 timing_scope='per point only: includes original historical root, lookup, reconstruction and original proof bytes; signed attachment and source generation outside',
                 compiler=subprocess.check_output(['c++','--version'],text=True).splitlines()[0],
                 openssl=subprocess.check_output(['openssl','version'],text=True).strip(),platform=platform.machine(),methods=result)
    (target/('native-results'+suffix+'.json')).write_text(json.dumps(outcome,indent=2)+'\n')
    return outcome


def build():
    OUT.mkdir(parents=True,exist_ok=True)
    local=Path(__file__).resolve().parent
    unit=local/'vindex_native_lifetime_bench.cpp'; includes=local/'vindex_native_lifetime_reader.hpp'
    options=['-O3','-march=native','-std=c++20','-Wall','-Wextra','-Werror','-Wno-deprecated-declarations']
    fingerprint=sha256(unit.read_bytes()+includes.read_bytes()+str(options).encode()+
                       subprocess.check_output(['c++','--version'])).hexdigest()[:16]
    binary=OUT/('lookup-'+fingerprint)
    if not binary.exists():
        with TemporaryDirectory(dir=OUT) as scratch:
            temp=Path(scratch)/'lookup'
            subprocess.run(['c++',*options,unit,'-lcrypto','-o',temp],check=True)
            temp.replace(binary)
    return binary


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+',choices=NAMES)
    cli.add_argument('--rounds',type=int,default=3)
    cli.add_argument('--cpu',type=int)
    cli.add_argument('--no-prepare',action='store_true')
    cli.add_argument('--expanded',action='store_true',help='load only shared decoded routing/addresses and saved-bank ordinal indexes in RAM')
    args=cli.parse_args()
    require(args.rounds>0,'positive repeat count required')
    binary=build();core=args.cpu if args.cpu is not None else min(os.sched_getaffinity(0))
    for case in args.cases:
        if not args.no_prepare:stage(case)
        v=check(case,args.rounds,core,expanded=args.expanded,binary=binary)
        print(case,[(k,round(m['workloads']['ordinary']['cpu_ns_median_trial']['mean']/1000,2),
                    v['source']['modes'][k]['complete_point_and_post_files']) for k,m in v['methods'].items()],flush=True)
