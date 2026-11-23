"""Audit the two-way source handoff against genuine native roots and inconsistent reverse advice."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json

from blind_native_hash_program import Program,placement,encode,boundary_digest,evaluate_cut
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
from shared_window_service import release


def run(case,n):
    s=obtain(case,n)
    dates=[v.size for v in s.views['ordinary'][1:]]
    leaves=[TreeHash.leaf(row) for row in s.raw]
    result={}
    for role in ('ordinary','grouped'):
        def build(seed):return Program(s.labels,dates,s.trust.rules(),(role,),seed=seed)
        with ThreadPoolExecutor(max_workers=3) as pool:
            p,other=list(pool.map(build,(b'left',b'right')))
        assert p.gates==other.gates and p.outputs==other.outputs
        values,roots=p.complete(leaves);assert all(h==release(k,s.views[k][e])[2] for (k,e),h in roots.items())
        output_ids={v for v in p.outputs.values() if type(v) is int}
        arms=[]
        for prices in ((8,1,64,1),(6,1,48,1),(7,1,32,1),(12,1,128,1)):
            pr,vr,fwd,back=prices
            one=placement(p,{},pr,vr,fwd,recompute=True)
            both=placement(p,{},pr,vr,fwd,upstream=back,recompute=True)
            assert both.cost<=one.cost
            def check(vals):
                return evaluate_cut(p,both,{},boundary_digest(both,vals,two_way=True),
                    iter(vals[j] for j in sorted(both.sent-output_ids)),roots,two_way=True)
            check(values)
            if both.received_by_prover:
                false=values.copy();rev=min(both.received_by_prover)
                false[rev]=bytes([false[rev][0]^1])+false[rev][1:]
                for j,g in enumerate(p.gates,len(p.positions)):
                    if j in both.prover:false[j]=g.output(false)
                try:check(false)
                except ValueError:pass
                else:raise AssertionError('accepted a false native reverse input')
            desc,refs=encode(p,n,both,two_way=True)
            arms.append(dict(prices=prices,closed=one.cost,bidirectional=both.cost,forward=len(both.sent),
                             back=len(both.received_by_prover),duplicated=len(both.prover&both.receiver),
                             private_gate_tape_bytes=len(desc),program=sha256(desc).hexdigest()))
        result[role]=arms
    root=Path('tmp/blind-native-program-2026-11-23')
    (root/f'{case}{n}-two-way.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,[(r,v[0]['closed'],v[0]['bidirectional'],v[0]['back']) for r,v in result.items()])


if __name__=='__main__':
    run('go',144);run('sabre',464)
