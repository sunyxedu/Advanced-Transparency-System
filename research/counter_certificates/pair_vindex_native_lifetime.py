"""Interleave eight physical/cache configurations on one CPU, including every old-date worst witness."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from struct import iter_unpack
import subprocess
from tempfile import TemporaryDirectory

from bench_vindex_native_lifetime import FIELDS,MEAS,META,MODES,OUT,audit_opens,build,metric,physical_sections
from check_vindex_lifetime_cache import NAMES
from packed_digit_runs import require


def trial(case,method,fast,binary,cpu,rep,report,expected,isolated):
    dest=OUT/case;run=dest/'paired';run.mkdir(exist_ok=True)
    name=method+('-expanded' if fast else '-packed')+'-'+str(rep)
    record=run/(name+'.json')
    exe_hash=sha256(binary.read_bytes()).hexdigest()
    if record.exists():
        v=json.loads(record.read_bytes())
        require(v['binary']==exe_hash and v['head']==report['original_map_scope'] and
                v['all_replies']==report['oracle_response_sha256'] and v['cpu']==cpu,'different existing native measurement')
        return v
    with TemporaryDirectory(dir=run) as pending:
        path=Path(pending);timefile=path/'work';file=path/'native-answers'
        # The query producer does not receive oracle contents, native maxima, mask certificates or any full
        # node table. Each selected archive consists only of its saved hash bank and common original files.
        cmd=['taskset','-c',str(cpu),binary,dest/'routing',dest/'post',dest/'banks'/method,
             ('full' if method=='full' else 'selected')+('-expanded' if fast else ''),
             dest/'oracle'/'points',timefile,file if rep==0 else '-']
        process=subprocess.check_output(cmd,text=True)
        meta=dict(zip(META,map(int,process.split()),strict=True))
        if rep==0:
            require(file.read_bytes()==(dest/'oracle'/'all-replies').read_bytes(),'new native stream differs from source')
        rows=list(MEAS.iter_unpack(timefile.read_bytes()))
        require(len(rows)==len(expected) and all(row[2]==value for row,value in zip(rows,expected)),
                'cached point work differs from the independently computed optimum')
        o=report['query_counts']['ordinary'];u=report['query_counts']['unique_maximizers']
        groups=dict(ordinary=rows[:o],maximizer_union=rows[o:o+u],
                    own_maximizers=[rows[i] for i in report['modes'][method]['all_witness_query_indices']])
        require(max(row[2] for row in groups['own_maximizers'])==report['modes'][method]['theoretical_maximum_actual_point'],
                'native workload failed to hit its bound')
        measured={}
        for cls,subset in groups.items():
            measured[cls]={key:metric([r[i] for r in subset]) for i,key in enumerate(FIELDS)}
        out=dict(case=case,method=method,fast=fast,rep=rep,cpu=cpu,binary=exe_hash,head=report['original_map_scope'],
                 all_replies=report['oracle_response_sha256'],metadata=meta,work=measured,isolated_read_files=isolated)
        temp=path/'completed.json';temp.write_text(json.dumps(out)+'\n');temp.replace(record)
        return out


def run(case,rounds,core,binary):
    d=OUT/case;report=json.loads((d/'manifest.json').read_bytes())
    require(rounds>=1,'positive repeat count')
    expected={m:[row[0] for row in iter_unpack('>I',(d/'oracle'/(m+'-hashes')).read_bytes())] for m in MODES}
    configurations=[(m,fast) for m in MODES for fast in (False,True)]
    # A balanced Latin square for eight treatments: every method visits every ordinal position
    # and each immediately preceding treatment once over eight rounds.
    rotation=(0,1,7,2,6,3,5,4)
    isolate={f:audit_opens(case,binary,core,expanded=f) for f in (False,True)}
    samples={m+('-expanded' if f else '-packed'):[] for m,f in configurations}
    for rep in range(rounds):
        for idx in rotation:
            m,fast=configurations[(idx+rep)%len(configurations)]
            v=trial(case,m,fast,binary,core,rep,report,expected[m],isolate[fast])
            samples[m+('-expanded' if fast else '-packed')].append(v)
    summary={}
    for name,runs in samples.items():
        first=runs[0]
        g=summary[name]={}
        g['physical_point_and_post_bytes']=report['modes'][first['method']]['complete_point_and_post_files']
        g['physical_with_original_raw_bytes']=report['modes'][first['method']]['with_original_raw_store']
        g['walltime_scope']='warm file-backed single-reader kernel, external source/issuer/signature and transport outside'
        g['shared_navigation_ram']=first['metadata']['decoded_shared_navigation_bytes']
        g['shared_cache_index_ram']=first['metadata']['decoded_selection_index_bytes']
        g['max_allocated_reader_work_and_output']=sum(first['metadata'][k] for k in
            ('workspace_descriptor_bytes','allocated_dfs_bytes','allocated_path_bytes','allocated_output_bytes'))
        g['reader_heap_dfs_bytes']=first['metadata']['allocated_dfs_bytes']
        g['startup_ns']=median(v['metadata']['open_ns'] for v in runs)
        g['process_rss_peak_kib']=max(v['metadata']['peak_rss_kib'] for v in runs)
        g['measured_major_page_faults']=sum(v['metadata']['major_faults'] for v in runs)
        g['groups']={}
        for kind in first['work']:
            original=first['work'][kind]
            g['groups'][kind]={k:v for k,v in original.items() if k not in ('cpu_ns','wall_ns')}
            for clock in ('cpu_ns','wall_ns'):
                g['groups'][kind][clock]={q:median(v['work'][kind][clock][q] for v in runs) for q in original[clock]}
    doc=dict(case=case,rounds=rounds,cpu=core,binary_sha256=sha256(binary.read_bytes()).hexdigest(),
        proof_stream_sha256=report['oracle_response_sha256'],ordinary_proof_hash=report['ordinary_native_proof_hash'],
        file_sections=physical_sections(d,report),root_pins=report['modes']['global']['fixed_root_words'],
        tested=report['query_counts'],source_signature_bridge_bytes=report['source_signature_and_bridge_bytes'],
        planning_certificate=report['selection_certificate_bounds'],controls=summary)
    (d/'paired-summary.json').write_text(json.dumps(doc,indent=2)+'\n')
    print(case,{m:round(v['groups']['ordinary']['cpu_ns']['mean']/1000,2) for m,v in summary.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('cases',nargs='+',choices=NAMES)
    p.add_argument('--rounds',type=int,default=8)
    p.add_argument('--cpu',type=int)
    a=p.parse_args();binary=build()
    core=a.cpu if a.cpu is not None else min(os.sched_getaffinity(0))
    for case in a.cases:run(case,a.rounds,core,binary)
