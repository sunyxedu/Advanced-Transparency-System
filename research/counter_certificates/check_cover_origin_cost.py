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
import causal_cover_source as causal
from check_extended_source_queries import questions
from check_shared_window_genesis import config
from check_sorted_edit_edges import config as source
import check_shared_window_service as original
import covering_history as cv
import external_prefix_caps as caps
from native_crossover_reader import carriage
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed
from shared_window_service import pack_questions


def check(a):
    s,m,archive=source(a)
    home=a.root/a.case/str(a.end)/a.job
    meta=json.loads((home/'job.json').read_bytes())
    cert=(home/'receipt').read_bytes()
    static=a.program=='static'
    if static:
        layout=cv.Material([(k,p,archive.raw_hashes[p]) for k,p in sorted(archive.terms)],a.end)
    else:
        layout=causal.Stream(s,m,start=len(m.frames),stop=len(m.frames))
    baseline=Path('tmp/native-source-crossover-2026-11-22')/a.case/str(a.end)
    baseline=next(baseline.glob('results-flat-original-range.json'),baseline/'results-flat-range.json')
    prior_run=json.loads(baseline.read_bytes())
    store,_,_,_,_,notes=config(a.case)
    host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    root=Path('tmp/history-layout-2026-11-22')
    # Only public trust/verification files enter the sealed receiver's working directory.
    files=[store/'trust',host,notes,Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id'),
           root/'cover-approved/covering_history.id',root/'causal-approved/causal_cover.id']
    if a.program=='seeded':
        files.extend([root/'seeded-approved/seeded_causal_cover.id',root/'causal-seed-approved/causal_cover_seed.id'])
    results={}
    for kind in (('raw',) if meta['authority']=='raw' else ('ordinary','grouped')):
        for many in (False,True):
            name='complete_popular' if many else 'rare_latest_and_absence'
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
            gold=caps.encode(truth)
            assert sha256(gold).hexdigest()==ref['expected_sha256']
            prices={}
            for choice in (('cut','early','shared') if static else ('cut','early','shared','cut-live','shared-live')):
                packet=cv.build(s,m,layout,kind,q,early=choice=='early',shared=choice.startswith('shared'),known_live=choice.endswith('-live'))
                tag={'static':b'CVcold01','causal':b'CAcold01','seeded':b'C2cold01'}[a.program]
                wire,br,_=carriage([tag,cert,signature,[prior,packet]])
                label=kind+'-'+name+('-'+choice)
                request_file=home/(label+'.req')
                request_file.write_bytes(req)
                for enc,payload in [('sw',wire),('br',br)]:
                    path=home/(label+'.'+enc)
                    path.write_bytes(payload)
                    with TemporaryDirectory() as temp:
                        specific=[] if kind=='raw' else [store.parent/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')]
                        for f in files+specific:
                            dest=Path(temp)/f;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(f.resolve())
                        now=perf_counter()
                        proc=subprocess.run([sys.executable,Path(__file__).with_name('cover_origin_receiver.py').resolve(),
                             a.case,kind,a.program,request_file.resolve(),path.resolve()],cwd=temp,capture_output=True,check=True)
                        elapsed=perf_counter()-now
                        assert proc.stdout==gold
                    prices[label+'/'+enc]=dict(bytes=len(payload),hash=sha256(payload).hexdigest(),
                          protected_result_sha256=sha256(gold).hexdigest(),isolated_verify_seconds=elapsed)
            results[kind+'/'+name]=dict(alternatives=prices,raw_direct_bytes=min(ref['matched']['original_genesis'][b]['bytes']
                                          for b in ('sw','br11')) if 'original_genesis' in ref['matched'] else None,
                                        requests=len(q),results=sum(map(len,truth)))
    (home/'detached-prices.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    return {k:min(p['bytes'] for p in v['alternatives'].values()) for k,v in results.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('end',type=int);p.add_argument('job')
    p.add_argument('--program',choices=('static','causal','seeded'),default='static')
    p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(check(a),sort_keys=True))
