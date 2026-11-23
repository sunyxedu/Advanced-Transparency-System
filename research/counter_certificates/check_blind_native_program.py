"""Recompile real historical expressions from labels alone and price genuine root validation at matched boundaries."""

from hashlib import sha256
from itertools import product
from pathlib import Path
import json
from blind_native_hash_program import Program,placement,encode,evaluate_cut
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
from shared_window_service import release


def run(case,n):
    s=obtain(case,n);dates=[v.size for v in s.views['ordinary'][1:]]
    leaves=[TreeHash.leaf(v) for v in s.raw];reports={}
    for role in ('ordinary','grouped'):
        p=Program(s.labels,dates,s.trust.rules(),(role,))
        other=Program(s.labels,dates,s.trust.rules(),(role,),seed=b'independent markers')
        assert (p.gates,p.positions,p.outputs)==(other.gates,other.positions,other.outputs)
        values,roots=p.complete(leaves)
        assert all(value==release(k,s.views[k][e])[2] for (k,e),value in roots.items())
        stats=[]
        for p_cost,l_cost,t_cost in [(1,0,0),(7,1,32),(3,1,32),(2,1,16),(7,1,256),(1,1,32),(1,3,32)]:
            known={4:leaves[4]};chosen=placement(p,known,p_cost,l_cost,t_cost)
            tape,sent=encode(p,n,chosen)
            outputs={j for j in p.outputs.values() if type(j) is int}
            available=set(i for i,pos in enumerate(p.positions) if pos in known)
            wire=[values[j] for j in sent if j not in outputs|available]
            commit=sha256(b'BHsend01'+b''.join(values[j] for j in sent)).digest()
            evaluate_cut(p,chosen,known,commit,iter(wire),roots)
            stats.append(dict(prices=[p_cost,l_cost,t_cost],terms=len(wire),all_crossing=len(sent),
                              supplied_raw=sum(j<len(p.positions) for j in sent if j not in outputs|available),
                              guest_ops=len(chosen.prover-set(range(len(p.positions)))),prover_cost=chosen.prover_cost,
                              reader_cost=chosen.receiver_cost,typed_program_bytes=len(tape)))
        reports[role]=dict(rows=n,emitting=len(p.positions),operations=len(p.gates),trials=stats)
    dest=Path('tmp/blind-native-program-2026-11-23');dest.mkdir(parents=True,exist_ok=True)
    (dest/f'{case}{n}.json').write_text(json.dumps(reports,indent=2)+'\n')
    print(case,n,[(k,r['operations']) for k,r in reports.items()])


if __name__=='__main__':
    import argparse
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case');a.add_argument('n',type=int);v=a.parse_args();run(v.case,v.n)
