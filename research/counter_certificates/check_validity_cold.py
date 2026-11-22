"""Pair complete cover receipts and query data with genuinely held historical roots in a detached process."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys
from time import perf_counter

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_shared_window_genesis import config
from check_sorted_edit_edges import config as source
import check_shared_window_service as original
import validity_source as protocol
from validity_history import History
from validity_code_lengths import Weighted
from validity_cold_receiver import IMAGES, BASE, BH, HOST
from age_core_recode import SharedCores
from explicit_validity_path import attach
import external_prefix_caps as caps
from native_crossover_reader import carriage
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,read_questions


def check(a):
    s,m,archive=source(a)
    home=a.root/a.case/str(a.end)/a.job
    meta=json.loads((home/'job.json').read_bytes())
    cert=(home/'receipt').read_bytes()
    pair=divmod(int(a.program[-2:]),10) if a.program.startswith('compact') else None
    layout=History([(k,p,archive.raw_hashes[p]) for k,p in sorted(archive.terms)],uniform=bool(pair or meta.get('uniform')))
    if pair:
        layout=SharedCores(layout,*pair)
        parent=Path(meta['assumptions'][0]).read_bytes()
    if a.program=='weighted':layout=Weighted(layout,a.end,extra=meta['extra'])
    baseline=Path('tmp/native-source-crossover-2026-11-22')/a.case/str(a.end)
    baseline=next(baseline.glob('results-flat-original-range.json'),baseline/'results-flat-range.json')
    prior_run=json.loads(baseline.read_bytes())
    store,_,_,_,_,notes=config(a.case)
    files={store/'trust',HOST,notes,BH,BASE,IMAGES[a.program]}
    results={}
    roles=('raw',) if meta['authority']=='raw' else ('ordinary',) if a.all else ('ordinary','grouped')
    for kind in roles:
        for many in ((None,) if a.all else (False,True)):
            name='complete_popular' if many else 'rare_latest_and_absence'
            if a.all:
                assert kind=='ordinary'
                area=Path('tmp/shared-successor-facts-2026-11-22')/(a.case+str(a.end))
                prior_control=json.loads((area/'full-original-controls/checked.json').read_bytes())
                qs=read_questions(codec.decode((area/'mixed-ordinary/all-request').read_bytes()))
                name='all'
                ref=dict(expected_sha256=prior_control['answer_vector_sha256'],matched={})
            else:
                ref=prior_run['profiles']['ordinary' if kind=='raw' else kind][name]
                qs=questions(s,'ordinary' if kind=='raw' else kind,many)
            if kind=='raw':
                q=[v[1:-1] for v in qs]
                truth=replay.answers(s.raw,s.labels,q)
                req=caps.encode(q)
                prior=b''
                signature=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
            else:
                q=qs;truth=original.wanted(s,q)
                req,_=codec.encode(pack_questions(q))
                prior=compact_claim(kind,s.sources[kind],q)
                signature=s.signature
            gold=caps.encode([sha256(caps.encode(t)).digest() for t in truth] if a.all else truth)
            assert sha256(gold).hexdigest()==ref['expected_sha256']
            prices={}
            choices=('shared','explicit','direct') if pair else ('shared',) if a.program=='weighted' else ('basic','shared')
            for choice in choices:
                packet=protocol.build(s,m,layout,kind,q,compact=choice!='basic')
                if choice=='explicit':packet[-1]=attach(layout,packet[-1])
                if choice=='direct':
                    wire,br,_=carriage([b'AVdirect',parent,signature,[prior,packet,b''.join(layout.cells)]])
                else:wire,br,_=carriage([b'AVcold01',cert,signature,[prior,packet]])
                label=kind+'-'+name+('-'+choice)
                request_file=home/(label+'.req')
                request_file.write_bytes(req)
                for enc,payload in [('sw',wire),('br',br)]:
                    path=home/(label+'.'+enc)
                    path.write_bytes(payload)
                    with TemporaryDirectory() as temp:
                        specific=[] if kind=='raw' else [store.parent/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')]
                        for f in files.union(specific):
                            dest=Path(temp)/f;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(f.resolve())
                        now=perf_counter()
                        proc=subprocess.run([sys.executable,Path(__file__).with_name('validity_cold_receiver.py').resolve(),
                             a.case,kind,a.program,request_file.resolve(),path.resolve(),str(meta.get('extra',0)),*(['--answer-digests'] if a.all else [])],cwd=temp,capture_output=True,check=True)
                        elapsed=perf_counter()-now
                        assert proc.stdout==gold
                    prices[label+'/'+enc]=dict(bytes=len(payload),hash=sha256(payload).hexdigest(),
                          protected_result_sha256=sha256(gold).hexdigest(),isolated_verify_seconds=elapsed)
            results[kind+'/'+name]=dict(alternatives=prices,raw_direct_bytes=min(ref['matched']['original_genesis'][b]['bytes']
                                          for b in ('sw','br11')) if 'original_genesis' in ref['matched'] else None,
                                        requests=len(q),results=sum(map(len,truth)))
    (home/('detached-all.json' if a.all else 'detached-prices.json')).write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    return {k:min(p['bytes'] for p in v['alternatives'].values()) for k,v in results.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('end',type=int);p.add_argument('job')
    p.add_argument('--all',action='store_true')
    p.add_argument('--program',choices=('static','step','weighted','compact31','compact23'),default='static')
    p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(check(a),sort_keys=True))
