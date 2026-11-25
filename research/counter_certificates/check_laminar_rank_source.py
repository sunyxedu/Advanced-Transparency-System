"""Compare sparse occurrence marks, full ranks and the original signed hash/source controls."""

from argparse import ArgumentParser
from contextlib import closing
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from build_ordered_catalog_cut_source import AREA as CUT
from carry_splice_reader import unpack as open_delta
from check_carry_splice_source import assets
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
from external_prefix_caps import encode,decode
import laminar_rank_source as source
from laminar_rank_log import frontier, read
from packed_digit_runs import require
from public_repair_service import wire
from rank_page_cover import Directory
from vindex_external_audit import SourceValues


AREA=Path('tmp/laminar-rank-marks-2026-11-25')
FREQUENCY=Path('tmp/frequency-bank-source-2026-11-25/sabre464/crossover/complete.json')


def median_time(call, reps=9):
    samples=[]
    for _ in range(reps):
        t=process_time();ans=call();samples.append(process_time()-t)
    return ans,median(samples)


def detached(cfg,q,packet):
    with TemporaryDirectory() as tmp:
        d=Path(tmp); conf=d/'cfg'; req=d/'q'
        conf.write_bytes(encode(cfg)); req.write_bytes(encode(q))
        start=perf_counter()
        p=subprocess.run([sys.executable,Path(source.__file__).resolve(),conf,req],input=packet,capture_output=True,cwd=d)
        require(p.returncode==0,'independent original authority and old query: '+p.stderr.decode()[-1000:])
        return decode(p.stdout),perf_counter()-start


def test_case(case, out):
    name,folder,cfg,names,dates,*_=assets(case)
    out.mkdir(parents=True,exist_ok=True)
    frames=[];certs=[];links=[]
    for i,n in enumerate(dates,1):
        tag,_,cert,end,cols,words,tiles,_,link=open_delta((Path('tmp/rolling-carry-catalog-2026-11-25')/name/f'{i}.delta').read_bytes())
        require(tag==b'CATdelta1' and n==end,'wrong retained original cut')
        frames.append([end,cols,words,tiles]);certs.append(cert);links.append(link)
    time_start=perf_counter()
    cuts,external=source.source_rows(cfg,[certs[-1],links[-1],frames])
    authority_time=perf_counter()-time_start
    with closing(SourceValues(folder,existing=True)) as values:
        bodies=[values.rows(i) for i in range(dates[-1])]
    raw=Directory(TreeHash,True)
    for body in bodies:
        raw.append_leaf(TreeHash.leaf(body))
    require(all(raw.at(n).root==h for n,h,_ in cuts),'mismatched true original raw leaves')
    questions={}
    hot=max(sorted(names),key=lambda k:len(names[k]))
    if case=='sabre':
        for f in sorted((CUT/name/'crossover').glob('*/query')):
            questions[f.parent.name]=[*decode(f.read_bytes()),False]
    for i,n in enumerate(dates,1):
        for label,key,lo,hi,last in [('hot-latest',hot,0,n,True),('hot-window',hot,n//3,2*n//3,False),
                                      ('absent',b'!!laminar-unknown!!',0,n,False)]:
            questions[f'{i}-{label}']=[i,n,raw.at(n).root,key,lo,hi,last,True]
    guides={}
    if case=='sabre':
        guides=json.loads(FREQUENCY.read_bytes())
        require(set(guides)<=questions.keys(),'missing published comparator')
    report={'name':name,'dates':dates,'signed_original_size':external,'original_rows':len(bodies),
            'raw_bytes':sum(map(len,bodies)),'source_verify_wall_s':authority_time,'sources':[], 'schemes':{},'cold':{}}
    for t,cert in zip(dates,certs,strict=True):
        report['sources'].append(dict(n=t,receipt_bytes=len(cert),receipt_sha256=sha256(cert).hexdigest()))
    for scheme in ('none','sample','mixed','pages','mixed2','mixed3','mixed4','absolute'):
        start=process_time();owner,pins=source.build(cuts,scheme);build_cpu=process_time()-start
        profile=dict(postings=len(owner.rows),keys=len(names),source_build_cpu_s=build_cpu,
                     source_profile_digest=source.source_digest(Trust(*cfg[0]),pins,scheme).hex(),
                     occurrence_payload_bytes=sum(map(len,owner.wires)),mark_bytes=owner.mark_bytes,
                     maximum_mark_bytes=max(map(lambda r:len(r.marks),owner.rows),default=0),
                     external_mark_page_bytes=getattr(owner.codec,'page_bytes',0),
                     external_mark_page_digests=getattr(owner.codec,'page_words',0),
                     chronological_digest_bytes=32*sum(map(len,owner.tape.layers)),routing=owner.routes.sizes(),
                     issuance_pins=[list(astuple(p)[:1])+[p.raw_root.hex(),p.count,p.root.hex()] for p in pins],queries={})
        report['schemes'][scheme]=profile
        for label,q in questions.items():
            i,n,root,k,lo,hi,last,strict=q
            expected=[(p,bodies[p]) for p in names.get(k,[]) if lo<=p<hi]
            if last:
                expected=expected[-1:]
            pin=pins[i-1];key=source.routed(k);cut=raw.at(n)
            proof,gen=median_time(lambda:owner.prove(pin,key,lo,hi,last,bodies,strict=strict,raw_cut=cut))
            answer,cpu=median_time(lambda:read(pin,key,lo,hi,last,proof,owner.codec,strict=strict))
            require(answer==expected,'wrong genuine historical answer')
            obj=decode(proof)
            profile['queries'][label] = dict(answer_records=len(answer),answer_raw_bytes=sum(len(x) for _,x in answer),
                terminal=obj[1],row_openings=len(obj[3]),mark_bytes_opened=sum(len(decode(s)[-1]) for _,s in obj[3]),
                frontier_words=len(obj[4])//32,raw_frontier_words=len(obj[7])//32,
                extra_mark_pages=len(obj[8]) if len(obj)>8 else 0,
                bytes=len(proof),compressed_bytes=len(wire(obj)),prove_cpu_ms=1e3*gen,verify_cpu_ms=1e3*cpu)
            # A true old source receipt for the actual requested epoch. Cold reproduction pays all input evidence.
            if scheme!='mixed' or (label not in guides and label not in (f'{len(dates)}-absent',f'{len(dates)}-hot-latest')):
                continue
            trim=source.trimmed_source(frames[:i],answer)
            result={}
            for mode,evidence in [('mixed',proof),('direct',[[body for _,body in answer],obj[7]])]:
                packet=wire([b'LMRcold1',mode,certs[i-1],links[i-1],trim,evidence])
                got,secs=detached(cfg,q,packet)
                require(got==[external,[[p,b] for p,b in answer]],'unlicensed original or cold response')
                result[mode]=dict(zstd12_bytes=len(packet),fresh_cold_wall_s=secs,wire_sha256=sha256(packet).hexdigest(),
                                  answer_sha256=sha256(encode(got)).hexdigest())
                if label in guides:
                    require(result[mode]['answer_sha256']==guides[label]['answer_sha256'],'changed published real workload')
            if label in guides:
                old=guides[label];result['frequency_stock']={k:old[k] for k in ('complete_bytes','selected_suffix_bytes','receipt_bytes')}
                result['other_stock_and_raw']={k:v['bytes'] for k,v in old['controls'].items() if 'bytes' in v}
            report['cold'][label]=result
    p=out/(name+'.json');p.write_text(json.dumps(report,indent=2)+'\n')
    print(name,{s:[r['mark_bytes'],r['occurrence_payload_bytes']] for s,r in report['schemes'].items()},
          {k:[v['mixed']['zstd12_bytes'],v['direct']['zstd12_bytes']] for k,v in report['cold'].items()},flush=True)


if __name__=='__main__':
    args=ArgumentParser(description=__doc__);args.add_argument('case',choices=['go','sabre']);args.add_argument('--out',type=Path,default=AREA)
    o=args.parse_args();test_case(o.case,o.out)
