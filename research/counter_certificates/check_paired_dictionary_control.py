"""Stress the final-pairing crossover with identical request dictionaries, whole-message codecs and a same-source full-body ablation."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import zstandard

from check_extension_crossover import brotli_bytes
from check_paired_history_service import DATA,GOLD,detached
from check_derived_source_cut import unpack as commercial
import external_prefix_caps as caps
from licensed_record_projection import Workload,read_positions
import licensed_projection_receiver as native
from original_extension_indexes import build_case
import paired_source_backends as stage
import request_dictionary_transport as coupled
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions


def selections(family,case,n,source,portfolio,proof,job):
    previous=portfolio[family];directory=stage.ROOT/(case+str(n))/proof
    if family=='genesis':
        path=GOLD/(case+str(n))/'full-original-controls/original-genesis.sw'
        head,rows,wasm=genesis.unpack(path.read_bytes(),n)
        for layout in range(3):
            yield layout,caps.encode([head,genesis.record_tape(rows,layout),wasm]),len(rows)
        return
    parent=family if family!='ordinary-all-bodies' else 'ordinary'
    m=portfolio[parent];fmt=min(m['full_transports'],key=lambda k:m['full_transports'][k]['bytes'])
    packet=(directory/source/(parent+'-'+fmt+'.wire')).read_bytes()
    obj=commercial(packet) if packet.startswith(b'CU') else native.decode(packet)
    if obj[0]!=b'LPbatch1':
        yield 3,caps.encode(obj),None;return
    p=obj[4]
    if family=='ordinary-all-bodies':
        selected={i+1 for i in read_positions(len(p[1]),p[2])}
        p,_=job.packet(selected,set(range(n)),predict=p[9]);obj[4]=p
    count=len(read_positions(n,p[3]));rows=genesis.records(p[5],p[4],count)
    for layout in range(3):
        p[4]=layout;p[5]=genesis.record_tape(rows,layout)
        yield 3,caps.encode(obj),count


def run(case,proof):
    n,_=stage.CASES[case];root=stage.ROOT/(case+str(n));groth=root/proof
    matrix=json.loads((groth/'checked.json').read_text());s=build_case(case,n);result={}
    for source,entry in matrix.items():
        path=DATA/(case+str(n))/'ordinary'/source;req=path/'request';qwire=req.read_bytes();q=read_questions(codec.decode(qwire))
        gold=(GOLD/(case+str(n))/'mixed-ordinary'/(source+'-answers')).read_bytes()
        tables=[coupled.dictionary(i,qwire,q) for i in range(3)]
        dates=[v.size for v in s.views['ordinary'][1:]];job=Workload(s,q) if source=='all' else None
        results={}
        families=list(entry['arms'])
        if source=='all':families.append('ordinary-all-bodies')
        for family in families:
            basis=entry['arms']
            if family=='ordinary-all-bodies':basis=dict(basis,**{family:basis['ordinary']})
            options={}
            for lid,(layout,data,body_count) in enumerate(selections(family,case,n,source,basis,proof,job)):
                if family=='ordinary-all-bodies':
                    opts={'base-br11':b'QXbr'+brotli_bytes(data,compress=True),'base-zstd19':b'CU1'+zstandard.ZstdCompressor(level=19).compress(data)}
                    for label,wire in opts.items():
                        if label not in options or len(wire)<len(options[label][0]):options[label]=(wire,lid,body_count)
                for selector,table in enumerate(tables):
                    for alg in (0,1,2) if selector==0 else (0,1):
                        wire=coupled.encode(data,table,selector,alg,layout)
                        label=coupled.METHODS[alg]+('-'+coupled.NAMED[selector] if alg!=2 else '')
                        if label not in options or len(wire)<len(options[label][0]):options[label]=(wire,lid,body_count)
            best=min(options,key=lambda z:len(options[z][0]));wire,lid,bc=options[best]
            setting='raw' if family=='genesis' else proof;actual='ordinary' if family=='ordinary-all-bodies' else family
            file=groth/source/(family+'-request-dict.wire');file.write_bytes(wire)
            call=detached(case,setting,actual,req,file,dates)
            assert call.returncode==0,(source,family,call.stderr[-920:]);assert call.stdout==gold
            old=entry['arms'].get(family,{}).get('best')
            results[family]=dict(prior=old,best=min(old,len(wire)) if old is not None else len(wire),extra=len(wire),
                                 codec=best,layout_choice=lid,original_bodies=bc,wire_sha=sha256(wire).hexdigest(),
                                 compared={label:len(v[0]) for label,v in options.items()})
        result[source]=results;(root/('conditional.json' if proof=='groth16' else 'conditional-stark.json')).write_text(json.dumps(result,indent=2)+'\n')
        print(case,source,{k:(v['prior'],v['best'],v['codec']) for k,v in results.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=stage.CASES);p.add_argument('--backend',choices=['stark','groth16'],default='groth16');a=p.parse_args();run(a.case,a.backend)
