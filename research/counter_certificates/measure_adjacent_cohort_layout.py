"""Measure and reload live adjacency cohorts under the same genuine key-head trace as traffic-aware fixed trees."""

from collections import Counter
from hashlib import sha256
import argparse
import json
from pathlib import Path
from random import Random
from time import process_time

from adjacent_cohort_archive import dump,load
from adjacent_cohort_index import Archive,SmallSession,lookup
from measure_traffic_aware_merkle import inputs


def run(case,area):
    frames,_,basis = inputs(case)
    area.mkdir(parents=True,exist_ok=True)
    result = dict(origin=basis,methods={})
    for label,p in (('exact',1),('eighth',0.125),('birth-buckets',0)):
        arc = Archive(memo=True)
        rng = Random(3)
        work = Counter()
        start = process_time()
        for rows in frames:
            _,cost = arc.append(rows,int(rng.random()<p))
            work.update(cost)
        publish_cpu = process_time()-start
        data,info = dump(arc)
        file = area/(label+'.archive')
        file.write_bytes(data)
        bank = load(file.read_bytes())
        assert bank.states==arc.states
        arc.close()
        source = {}
        observations = Counter()
        max_depth = 0
        for epoch,frame in enumerate(frames,1):
            for key,old,new in frame:
                assert source.get(key)==old
                source[key]=new
                for date,wanted in ((epoch,new),(epoch-1,old)):
                    fact,nodes = bank.opening(key,date)
                    reader = SmallSession(proof=nodes)
                    assert lookup(reader,bank.states[date],key,fact)==wanted
                    reader.finish()
                    max_depth = max(max_depth,len(nodes))
                    observations['prior/new'] += 1
                    observations['nodes_opened'] += len(nodes)
            candidate = int.from_bytes(sha256(b'gap'+epoch.to_bytes(8,'big')).digest(),'big')
            fact,nodes = bank.opening(candidate,epoch)
            reader = SmallSession(proof=nodes)
            assert lookup(reader,bank.states[epoch],candidate,fact)==source.get(candidate)
            reader.finish()
            observations['other names']+=1
        result['methods'][label] = dict(**work,actual_native_blocks=work['structural_blocks']+2*work['row_hashes'],
            uncached_native_blocks=work['uncached_structure']+2*work['row_calls'],audit=observations,
            archive=info,max_observed_nodes=max_depth,root=bank.states[-1].root().hex(),
            publisher_and_root_only_verifier_cpu=publish_cpu)
        (area/'verified.json').write_text(json.dumps(result,indent=2)+'\n')
        print(case,label,result['methods'][label]['actual_native_blocks'],info['bytes'],max_depth,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','noisy'));p.add_argument('out',type=Path)
    a=p.parse_args();run(a.case,a.out/a.case)
