"""Real Sabre and Go controls using zero source receipts, with detached replay at the original application calendar."""

import argparse
from base64 import b64decode
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_signed_projection import load
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_codec as original_codec
import shared_window_genesis as replay
import shared_window_genesis_head as head
from shared_window_service import read_questions


SETS=('one','sparse-32','sparse-256','disjoint-key-windows','dense')


def config(case):
    tmp=Path('tmp')
    store=tmp/'horizon-projection-2026-11-21'/(case+'128')
    abi=tmp/'ct-semantic-vm-2026-11-18'
    if case=='sabre':
        calendar=[8,16,56,128]
        wasm=tmp/'typed-belt-argument-2026-11-18/ct-golden.wasm'
    else:
        require(case=='go','unknown signed workload')
        calendar=[16,20,128]
        wasm=abi/'sumdb.wasm'
    return store,Trust(*load(store,'trust')),calendar,wasm,abi/'reader-policy',tmp/'monotone-graph-2026-11-21/go-note/check'


def inputs(case, kind, cohort):
    folder=Path('tmp/shared-window-service-2026-11-22')/case/kind/cohort
    req=(folder/'request').read_bytes()
    return read_questions(original_codec.decode(req)),caps.decode((folder/'golden').read_bytes()),len(req)


def generate(case, directory):
    store,trust,calendar,wasm,_,go=config(case)
    link=load(store,'signed-head')
    name='sabre128.json' if case=='sabre' else 'go49152.json'
    corpus=json.loads((Path('tmp/checkpoint-boundaries-2026-11-19')/name).read_bytes())
    data=[b64decode(s,validate=True) for s in corpus['Texts']]
    tree=Directory(TreeHash,True)
    for value in data:
        tree.append_leaf(TreeHash.leaf(value))
    for count in sorted({replay.public_request(calendar,inputs(case,'ordinary',name)[0])[2] for name in SETS}):
        signed=head.prove(trust.origin,link,tree,count,go)
        for mode,code in (('installed',None),('fetched',wasm.read_bytes())):
            wire,metrics=replay.pack(signed,data[:count],code)
            base=directory/f'{count}-{mode}'
            base.write_bytes(wire)
            metrics.update(file_bytes=len(wire),signed_proof_bytes=len(caps.encode(signed)))
            base.with_suffix('.json').write_text(json.dumps(metrics,indent=2)+'\n')


def negative(trust,kind,calendar,q,wire,reader,wasm,go):
    signed,rows,module=replay.unpack(wire,replay.public_request(calendar,q)[2])
    checked=[]
    def refuse(label,asks,evidence,cal=calendar):
        try:
            replay.read(trust,kind,cal,asks,evidence,reader,wasm,go)
        except ValueError:
            checked.append(label)
        else:
            raise AssertionError('accepted '+label)
    def damaged(raw):
        return bytes([raw[0]^1])+raw[1:]
    for i,what in ((2,'wrong-raw-pin'),(7,'wrong-auxiliary-pin')):
        wrong=q[0][:]
        wrong[i]=damaged(wrong[i])
        refuse(what,[wrong],wire)
    refuse('altered-raw-record',q,replay.pack(signed,[damaged(rows[0]),*rows[1:]],module,())[0])
    refuse('altered-native-signed-proof',q,replay.pack([signed[0],damaged(signed[1])],rows,module,())[0])
    refuse('fetched-unapproved-mapper',q,replay.pack(signed,rows,b'invalid original mapper',())[0])
    wrong=list(calendar)
    wrong[q[0][0]-1]-=1
    refuse('different-issuance-size',q,wire,wrong)
    return checked


@contextmanager
def count_python_sha256():
    """Count SHA-256 calls in repository Python code. The real signature library and mapper are separate."""
    real=sha256
    here=Path(__file__).resolve().parent
    modules=[m for m in tuple(sys.modules.values()) if getattr(m,'sha256',None) is real
             and getattr(m,'__file__',None) and Path(m.__file__).resolve().parent==here]
    counts=dict(calls=0,initial_input_bytes=0)
    def counted(data=b'',**kwargs):
        counts['calls']+=1
        counts['initial_input_bytes']+=len(data)
        return real(data,**kwargs)
    for m in modules:
        m.sha256=counted
    try:
        yield counts
    finally:
        for m in modules:
            m.sha256=real


def meter(case,directory):
    _,trust,calendar,wasm,reader,go=config(case)
    results={}
    for kind in ('ordinary','grouped'):
        results[kind]={}
        for name in ('one','dense'):
            q,expected,_=inputs(case,kind,name)
            _,_,n=replay.public_request(calendar,q)
            wire=(directory/f'{n}-installed').read_bytes()
            with count_python_sha256() as counts:
                answers,work=replay.read(trust,kind,calendar,q,wire,reader,wasm,go)
            require([sha256(caps.encode(v)).digest() for v in answers]==expected,'different metered raw answer')
            results[kind][name]=dict(python_sha256=counts,work=work)
    (directory/'operations.json').write_text(json.dumps(results,indent=2)+'\n')


def detached(case, directory):
    _,trust,calendar,wasm,reader,go=config(case)
    report={}
    for kind in ('ordinary','grouped'):
        checked={}
        for name in SETS:
            q,golden,request_wire=inputs(case,kind,name)
            count=replay.public_request(calendar,q)[2]
            variants={}
            for mode in ('installed','fetched'):
                file=directory/f'{count}-{mode}'
                wire=file.read_bytes()
                answers,work=replay.read(trust,kind,calendar,q,wire,reader,wasm if mode=='installed' else None,go)
                require([sha256(caps.encode(answer)).digest() for answer in answers]==golden,
                        'different original answer from public raw genesis')
                meta=json.loads(file.with_suffix('.json').read_bytes())
                require(len(wire)==meta['file_bytes'],'changed actual cold response cost')
                variants[mode]=dict(cold_response=len(wire),cold_round_trip=len(wire)+request_wire,
                                    zstd_level_three=min(meta[f'layout{i}_z3'] for i in range(3)),
                                    raw_zstd=meta['selected_zstd_original_bytes'],level=meta['level'],layout=meta['layout'])
            record=dict(work=work,variants=variants,request_wire=request_wire,held_calendar_bytes=len(caps.encode(calendar)),
                        output_rows=sum(map(len,answers)),original_output_bytes=sum(len(v) for answer in answers for _,v in answer))
            if name=='one':
                record['negative']=negative(trust,kind,calendar,q,(directory/f'{count}-installed').read_bytes(),reader,wasm,go)
            checked[name]=record
        report[kind]=checked
    (directory/'detached.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def main():
    cli=argparse.ArgumentParser()
    cli.add_argument('case',choices=('sabre','go'))
    cli.add_argument('output',type=Path)
    cli.add_argument('--detached',action='store_true')
    cli.add_argument('--meter',action='store_true')
    args=cli.parse_args()
    directory=args.output/args.case
    directory.mkdir(parents=True,exist_ok=True)
    if args.meter:
        meter(args.case,directory)
        return
    if not args.detached:
        generate(args.case,directory)
    result=detached(args.case,directory)
    print(args.case,{k:{n:c['variants']['installed']['cold_response'] for n,c in d.items()} for k,d in result.items()})


if __name__=='__main__':
    main()
