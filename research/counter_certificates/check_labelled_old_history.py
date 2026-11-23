"""Price actual independent historical roots and rerun source-authenticated cold queries using the exact labeled cache."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_old_successor_windows import workload
from check_shared_successor import material
from check_shared_window_service import wanted
from check_successor_service import isolated
import external_prefix_caps as caps
import flat_sorted_source as flat
from historical_successor_peaks import HistoricalPaths,schedule
from labelled_successor_peaks import LabelledCalendar
from native_crossover_reader import carriage
import old_successor_windows as windows
from shared_window_service import pack_questions
import shared_window_codec as codec
from snapshot_hash_archive import Archive
import single_successor_source as source


def main(case,n,area):
    s,index,parent,cert,_,_ = material(case,n)
    origin = flat.Material(s,Archive())
    # Terminal setup may have different original raw dates with equal occurrence counts.
    dates = sorted({c.count for c in origin.cuts})
    cut = index.occ.at(index.occ.count)
    actual = LabelledCalendar(index)
    store = area/(case+str(n))
    store.mkdir(parents=True,exist_ok=True)
    info = dict(occurrences=index.occ.count,original_issuances=len(origin.cuts),
                distinct_counts=len(dates),sealed=cert is not None,layouts={})
    for b in (0,1,3,7,15,31):
        for t in (0,1,3,7):
            costs = {}
            for label,builder in [('universal',schedule),('observed',actual.plan)]:
                counts = [len(builder(v,b,t).sites) for v in dates]
                costs[label] = dict(words=sum(counts),maximum=max(counts),nonempty=sum(bool(c) for c in counts))
            assert costs['observed']['words']<=costs['universal']['words']
            info['layouts'][f'b{b}-t{t}'] = costs
    if cert:
        original = json.loads((source.ROOT/(case+str(n))/'old-cuts/verified.json').read_bytes())
        info['readers'] = {}
        history = HistoricalPaths(dates,3,1,cut.subroot,planner=actual.plan)
        retained = store/'labelled-history'
        retained.write_bytes(history.dump())
        history = HistoricalPaths(dates,3,1,cut.subroot,saved=retained.read_bytes(),planner=actual.plan)
        assert len(history.saved)==info['layouts']['b3-t1']['observed']['words']
        for role in ('ordinary','grouped'):
            q = workload(s,role)
            held = [[v['epoch'],bytes.fromhex(v['per_key_root'])] for v in original if v['role']==role]
            request = store/(role+'.request')
            request.write_bytes(codec.encode([b'SColdQ01',pack_questions(q),held,3])[0])
            proof = windows.build(s,index,origin,role,q,3,1,history)
            payload = [b'QXsucc01',cert.read_bytes(),s.signature,[1,parent,compact_claim(role,s.sources[role],q),proof]]
            sw,br,_ = carriage(payload)
            wire = store/(role+'.wire')
            wire.write_bytes(min((sw,br),key=len))
            result = isolated(case,role,request,wire)
            assert result.returncode==0,result.stderr[-800:]
            truth = caps.encode(wanted(s,q))
            assert result.stdout==truth
            info['readers'][role] = dict(questions=len(q),cold=wire.stat().st_size,
                                        answer_sha256=sha256(truth).hexdigest())
    (store/'verified.json').write_text(json.dumps(info,indent=2)+'\n')
    print(case,n,len(dates),info['layouts']['b3-t1'],flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('area',type=Path)
    args = p.parse_args()
    main(args.case,args.n,args.area)
