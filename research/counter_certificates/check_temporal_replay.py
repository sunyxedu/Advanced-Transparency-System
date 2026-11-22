"""Verify raw-only streaming replay with original public keys, policy, history pins and golden answers."""

import argparse,json
from hashlib import sha256
from pathlib import Path
from time import perf_counter

from check_shared_window_genesis import config
from shared_window_service import read_questions
import shared_window_codec as codec
import external_prefix_caps as caps
from temporal_replay_reader import read


def run(case,end,root,conditioned=False,limit=4096):
    _,trust,_,wasm,reader,notes=config(case)
    home=Path('tmp/shared-successor-facts-2026-11-22')/(case+str(end))
    costs=json.loads((home/'full-original-controls/checked.json').read_bytes())
    calendar=costs['original_calendar']
    q=read_questions(codec.decode((home/'mixed-ordinary/all-request').read_bytes()))
    golden=caps.decode((home/'mixed-ordinary/all-answers').read_bytes())
    before=perf_counter()
    reports={}
    for path in (home/'full-original-controls').glob('original-genesis.*'):
        answers,cost=read(trust,'ordinary',calendar,q,path,reader,wasm,notes,conditioned=conditioned,residual_limit=limit)
        assert [sha256(caps.encode(t)).digest() for t in answers]==golden
        reports[path.suffix]=cost
    from check_shared_native_histories import obtain
    s=obtain(case,end)
    cut=[v.root for v in s.views['grouped']]
    qs=[[*v[:-1],cut[v[0]]] for v in q]
    for path in (home/'full-original-controls').glob('original-genesis.*'):
        answers,cost=read(trust,'grouped',calendar,qs,path,reader,wasm,notes,conditioned=conditioned,residual_limit=limit)
        assert [sha256(caps.encode(t)).digest() for t in answers]==golden
        reports['grouped'+path.suffix]=cost
    result=dict(seconds=perf_counter()-before,asks=len(q),counts=reports,source_answer_vector=costs['answer_vector_sha256'])
    (root/(case+str(end)+('-covered' if conditioned else '-stream')+'.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp/temporal-native-source-2026-11-22'))
    p.add_argument('--conditioned',action='store_true');p.add_argument('--residual-limit',type=int,default=4096)
    a=p.parse_args();a.root.mkdir(parents=True,exist_ok=True)
    print(json.dumps(run(a.case,a.end,a.root,a.conditioned,a.residual_limit)))
