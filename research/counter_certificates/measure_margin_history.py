"""Audit cross-key semantic inference on original approved mapper outputs at every historical window."""

import argparse
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
from time import process_time
import zstandard

from check_four_slot_windows import query_fixture
from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import calendar,inputs
from ct_semantic_index import varint
import external_prefix_caps as caps
from margin_components import check_labels,components,unresolved_counts
from margin_inference import Margins
from margin_report import exceptions,Index,strict_counts
from margin_tie_opening import prove,read
from margin_type_graph import Gale,quotient
import nested_postings as native

OUT=Path('tmp/cross-key-margin-2026-11-23')


def tape(rows):
    return caps.encode([b''.join(varint(p-(ps[i-1]+1 if i else 0)) for i,p in enumerate(ps))
                        for ps in rows])


def evaluate(case,partition,extrema):
    n=SAMPLES[case];width=0 if case=='go' else 32
    raw,labels,leaves,sample,trust,_=inputs(case,n)
    dates=calendar(case,n,width)
    _,_,views,qs=query_fixture(case,width)
    assert sample.tree.at(n).root==views[-1].raw
    ends=dates if partition=='issued' else ([n] if partition=='terminal' else [*range(512,n,512),n])
    frames=[];locator=defaultdict(list);totals=Counter()
    files=OUT/(case+str(n));files.mkdir(exist_ok=True,parents=True)
    prefix=0;start=process_time()
    for end in ends:
        positions=defaultdict(list);degree=[];m=end-prefix
        for p,names in enumerate(labels[prefix:end]):
            distinct=set(names);degree.append(len(distinct))
            for name in distinct:positions[name].append(p)
        meta={k:(pp[0],pp[-1],len(pp)) for k,pp in positions.items()}
        scope=Margins(degree,meta,extrema=extrema)
        actual={k:tuple(p for p in positions[k] if a<=p<b) for k,(a,b,r) in scope.unknown.items()}
        tx=process_time()
        rows,cols,stats=components(scope,actual,peeling=True)
        totals['sparse_plan_us']+=int((process_time()-tx)*1e6)
        peeling_rows=stats.pop('core_rows');peeling_cols=stats.pop('core_cols')
        for f in ('arcs','vertices'):totals[f]+=stats[f]
        totals['max_level']=max(totals['max_level'],stats['levels'])
        tx=process_time();check_labels(scope,rows,cols)
        totals['direct_check_us']+=int((process_time()-tx)*1e6)
        check,ts=quotient(scope,max_pairs=120000)
        totals['quotient_type_pairs']+=ts['pairs']
        if check is not None:
            check_labels(scope,*check)
            chosen=unresolved_counts(scope,rows,cols)
            assert chosen==unresolved_counts(scope,*check)
            totals['quotient_solved_frames']+=1
        if not extrema:Gale({k:r for k,(a,b,r) in scope.unknown.items()},scope.cols)
        patch=exceptions(scope,rows,cols,actual)
        counts,_=strict_counts(scope,rows,cols)
        idx=Index(scope,rows,cols,patch)
        leg=[];new=[];certs=[];oldcerts=[]
        ccore=[0]
        for val in peeling_cols:ccore.append(ccore[-1]+val)
        for key,p in sorted(positions.items()):
            locator[key].append((prefix+p[0],prefix+p[-1],len(frames)))
            totals['all_occurrences']+=len(p)
            if key not in actual:continue
            a,b,need=scope.unknown[key];ps=actual[key];strict,t,z=counts[key]
            totals['residual_positives']+=len(ps);totals['residual_cells']+=b-a
            totals['tied_cells']+=t;totals['tied_positives']+=z;totals['minority_ties']+=min(z,t-z)
            if key in peeling_rows:
                totals['peeling_unresolved_cells']+=ccore[b]-ccore[a]
                totals['peeling_unresolved_positives']+=sum(peeling_cols[i] for i in ps)
            if b-a-need<need:
                here=set(ps);exceptions0=[q for q in range(a,b) if q not in here]
            else:exceptions0=ps
            totals['individual_minority']+=len(exceptions0)
            leg.append(exceptions0);new.append(patch[key])
            group=native.Group()
            for q in p:group.append(native.Node.single(prefix+q,leaves[prefix+q]))
            node=group.root()
            # Native positive- or negative-polarity authentication; signed raw returns are handled separately.
            claims={prefix+j:z<=t-z for j in patch[key]}
            receipt=prove(node,claims);read(node.ref,claims,receipt)
            certs.append(receipt);totals['tie_proof_bytes']+=len(receipt)
            control_claims={prefix+j:2*need<=b-a for j in exceptions0}
            classic=prove(node,control_claims);read(node.ref,control_claims,classic)
            oldcerts.append(classic);totals['individual_proof_bytes']+=len(classic)
        # Costs of transmitting source membership masks versus corrected positions (all assume the needed public context).
        zstd=zstandard.ZstdCompressor(level=9)
        totals['unsigned_independent_zstd']+=len(zstd.compress(tape(leg)))
        totals['unsigned_ties_zstd']+=len(zstd.compress(tape(new)))
        compact= caps.encode([[(rows[k]) for k in sorted(rows)],cols])
        totals['rank_hint_zstd']+=len(zstd.compress(compact))
        totals['fanout_zstd']+=len(zstd.compress(caps.encode(degree)))
        totals['tie_openings_zstd']+=len(zstd.compress(caps.encode(certs)))
        totals['individual_openings_zstd']+=len(zstd.compress(caps.encode(oldcerts)))
        frames.append((prefix,end,idx));prefix=end
    setup=process_time()-start;gate=process_time();digest=sha256();hits=0
    for e,size,query,_,expected in qs:
        name,pin,root,lo,hi,last=query
        assert pin<=size and sample.tree.at(pin).root==root
        entries=locator.get(name,())
        stop=bisect_left(entries,hi,key=lambda v:v[0])
        begin=bisect_left(entries,lo,key=lambda v:v[1])
        chosen=entries[begin:stop]
        if last:
            result=[]
            for _,_,f in reversed(chosen):
                a,b,idx=frames[f];ps=idx.read(name,max(0,lo-a),min(b,hi)-a,True)
                if ps:result=[a+ps[0]];break
        else:
            result=[]
            for _,_,f in chosen:
                a,b,idx=frames[f]
                result.extend(a+p for p in idx.read(name,max(0,lo-a),min(b,hi)-a))
        assert [(p,raw[p]) for p in result]==list(expected)
        for p in result:digest.update(p.to_bytes(8,'big')+sha256(raw[p]).digest())
        hits+=len(result)
    summary=dict(totals=totals,partition=partition,extrema=extrema,raw=n,keys=len(locator),frames=len(ends),
                 raw_root=sample.tree.at(n).root.hex(),signed_size=sample.signed_size,queries=len(qs),returned=hits,
                 answer=digest.hexdigest(),setup_cpu=setup,query_cpu=process_time()-gate)
    file=files/(partition+('-extrema' if extrema else '-counts')+'.json')
    file.write_text(json.dumps(summary,indent=2)+'\n')
    print(case,partition,extrema,dict((k,totals[k]) for k in ('residual_cells','tied_cells','individual_minority',
          'minority_ties','rank_hint_zstd','individual_proof_bytes','tie_proof_bytes')),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=tuple(SAMPLES))
    p.add_argument('--partitions',nargs='+',default=['issued','512','terminal'])
    args=p.parse_args()
    for part in args.partitions:
        for ext in (True,False):evaluate(args.case,part,ext)
