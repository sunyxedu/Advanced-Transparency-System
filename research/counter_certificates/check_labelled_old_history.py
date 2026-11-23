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
from labelled_successor_peaks import LabelledCalendar,LiveLabelledCalendar,PackedSites
from native_crossover_reader import carriage
import old_successor_windows as windows
from online_successor_peaks import Publisher
from rfc_catalog_query import verify_inclusion
from single_successor_index import K0,key_step,successor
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
    sites = PackedSites.encode(dates,3,1,actual.plan)
    site_file = store/'sites'
    site_file.write_bytes(sites.data)
    decoded = PackedSites(dates,site_file.read_bytes())
    history = HistoricalPaths(dates,3,1,cut.subroot,planner=decoded.plan)
    retained = store/'labelled-history'
    retained.write_bytes(history.dump())
    history = HistoricalPaths(dates,3,1,cut.subroot,saved=retained.read_bytes(),planner=decoded.plan)
    assert len(history.saved)==info['layouts']['b3-t1']['observed']['words']
    universal = HistoricalPaths(dates,3,1,cut.subroot)
    info['serialized_b3_t1'] = dict(universal=len(universal.dump()),labelled_hashes=retained.stat().st_size,
                                     labelled_sites=site_file.stat().st_size)
    # The actual mapper can deliver these (position, key) pairs in chronology; sorting the retained
    # fixture here only supplies that input. Make the native successor leaves from prior per-key state.
    events = sorted((p,k,raw) for k,p,raw in index.rows)
    leaves,chains = [],{}
    live = LiveLabelledCalendar()
    online = Publisher(leaves.__getitem__,extra=3,suffix_joins=1,perfect_width=8,planner=live.plan)
    for target in dates:
        while online.count < target:
            p,k,h = events[online.count]
            prev,state = chains.get(k,(0,K0))
            point = successor(k,p,prev,state)
            leaves.append(point)
            online.append(point)
            live.append(p,k)
            chains[k] = p+1,key_step(prev,state,p,h)
        assert online.issue()==index.occ.at(target).root
    assert online.suffixes==history.saved
    generated = online.reader(planner=decoded.plan)
    maximum = tested = 0
    for target,root in online.heads.items():
        state = generated.plan(target)
        for start,width,can in zip(state.starts,state.widths,state.licensed):
            if can:
                pos = start+width//2
                online.fresh = 0
                path,folds = generated.at(target,pos)
                verify_inclusion(target,pos,leaves[pos],root,path)
                maximum = max(maximum,online.fresh+folds)
                tested += 1
    assert maximum<=online.join_bound()
    info['online_b3_t1'] = dict(perfect_width=8,held_perfect=len(online.perfect),held_suffixes=len(online.suffixes),
                                  required_heads=len(online.heads),publish_perfect_joins=online.perfect_joins,
                                  publish_fold_joins=online.fold_joins,direct_paths=tested,max_observed_joins=maximum,
                                  promised_joins=online.join_bound())
    if cert:
        original = json.loads((source.ROOT/(case+str(n))/'old-cuts/verified.json').read_bytes())
        info['readers'] = {}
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
