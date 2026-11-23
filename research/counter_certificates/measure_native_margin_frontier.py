"""Native empty-window contours selected on real emitter histories, including already-deducible and unresolved source cells."""

import argparse
from collections import Counter,defaultdict
import json
from pathlib import Path
from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import inputs,calendar
from margin_components import components
from margin_inference import Margins
from margin_native_cut import ProofTree
from margin_native_frontier import optimal,verify,wire_optimum,decode_hint
from margin_tie_opening import prove
from margin_sparse_cut import check as sparse_check,hint_intervals,nonzero_runs
from ferrers_profile import RMQ
import nested_postings as np
from packed_digit_runs import require


def run(case):
    n=SAMPLES[case];rows,labels,leaves,sample,trust,_=inputs(case,n)
    dates=calendar(case,n,0 if case=='go' else 32)
    options={};base=0
    for j,end in enumerate(dates,1):
        pos=defaultdict(list);fans=[]
        for i,names in enumerate(labels[base:end]):
            unique=set(names);fans.append(len(unique))
            for key in unique:pos[key].append(i)
        info={k:(v[0],v[-1],len(v)) for k,v in pos.items()};scope=Margins(fans,info)
        actual={k:tuple(p for p in pos[k] if a<=p<b) for k,(a,b,_) in scope.unknown.items()}
        if not actual:base=end;continue
        alpha,beta,s=components(scope,actual,peeling=True)
        core_rank=RMQ([-b if active else 1 for b,active in zip(beta,s['core_cols'],strict=True)])
        for k,pp in actual.items():
            row=pos[k]
            for first,last in zip(row,row[1:]):
                if last-first<=1:continue
                for p in {first+1,(first+last)//2,last-1,core_rank.at(first+1,last)}:
                    strict=alpha[k]<beta[p];core=k in s['core_rows'] and s['core_cols'][p]
                    name='coupled' if strict and core else 'peeling' if strict else 'tie'
                    # Rank and shape intentionally select challenging true examples; this is not a timing workload.
                    score=(len(row),last-first)
                    if name in options and options[name][0]>=score:continue
                    options[name]=(score,base,end,scope,actual,k,(p,p+1),(first+1,last),pos)
        base=end
    result={};files=Path('tmp/cross-key-margin-2026-11-23')/(case+str(n))
    for name,item in options.items():
        score,base,end,scope,actual,k,single,gap,pos=item
        trees={}
        for key,P in pos.items():
            g=np.Group()
            for p in P:g.append(np.Node.single(base+p,leaves[base+p]))
            trees[key]=ProofTree(g.root())
        root={key:tr.root.ref for key,tr in trees.items()}
        for narrow,(lo,hi) in (('point',single),('gap',gap)):
            complete=optimal(scope,trees,k,lo,hi,base=base)
            all_bytes=wire_optimum(scope,trees,k,lo,hi,base=base)
            J=decode_hint(scope.n,lo,hi,all_bytes.hint)
            verify(scope.fanout,root,k,lo,hi,J,all_bytes.packets,base=base)
            kinds=sorted((*s,m) for s,m in Counter(scope.unknown.values()).items())
            sparse_check(scope.n,nonzero_runs(scope.cols),kinds,{q:scope.meta[q] for q in {k,*all_bytes.packets}},
                         {q:root[q] for q in all_bytes.packets},all_bytes.packets,[k],lo,hi,
                         hint_intervals(scope.n,lo,hi,all_bytes.hint),base=base)
            require(len(prove(trees[k].root,{base+p:False for p in range(lo,hi)}))==complete.direct,
                    'ordinary direct original query price differs')
            result[name+'-'+narrow]=dict(key=k.hex(),frame=[base,end],raw_window=[base+lo,base+hi],
                positive_count=len(pos[k]),native_minimum=complete.cost,
                ordinary_target_native=complete.direct,complete_hint=len(all_bytes.hint),including_row_ids_and_cut=all_bytes.cost,
                opened_groups=len(all_bytes.packets),source=sample.tree.at(end).root.hex())
            print(case,name,narrow,complete.direct,complete.cost,all_bytes.cost,flush=True)
    files.mkdir(parents=True,exist_ok=True);(files/'margin-cuts.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('case');a=parser.parse_args();run(a.case)
