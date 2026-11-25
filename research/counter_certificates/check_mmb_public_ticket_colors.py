"""Verify schedule-free canonical routing on the publicly known 64-bit MMB clock."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_mmb_client_stacks import CAPTURE,OUT,source,stats
from double_mmb_proofs import keccak256
from external_prefix_caps import decode,encode
from mmb_client_stacks import Server,advance,attach,fields,packet
from mmb_client_terms import CausalSource,Profile
from mmb_public_ticket_colors import LocalColor


def reject(call):
    try:call()
    except ValueError:return
    raise ValueError('accepted a noncanonical selector or a false public prefix')


def run(case,ticks,cutoff):
    raw,dates,auth=source(case,None)
    modes={}
    for mode in ('forward','double'):
        is_double=mode=='double'
        atoms=[keccak256(b'\0'+v) for v in raw] if is_double else raw
        golden=(CAPTURE/(case+'-f-mmb.roots') if not is_double else CAPTURE/'double'/(case+'-stock.roots')).read_bytes()
        def gold(n):return golden[32*(n-1):32*n] if n else (b'' if is_double else bytes(32))
        p=Profile(mode);q=CausalSource(Profile(mode));plan=LocalColor(cutoff)
        srv=Server(q,plan,sealed=True)
        w=srv.attach(0);state=attach(p,0,gold(0),w,plan.lanes,cutoff,sealed=True,route=plan)
        sequence=[];cpu=0;max_private=0
        for i,a in enumerate(atoms,1):
            assert q.append(a)==gold(i)
            if i<=ticks:
                msg=srv.advance(i,supplied=True)
                then=process_time()
                state,fee=advance(p,state,i,gold(i),msg,atoms=[a],in_place=True)
                cpu+=process_time()-then
                assert state.trusted==srv.vindex.root() and fee['routing_bytes']==0
                sequence.append((len(msg),fee['stack_value_words']+fee['old_tail_words']+fee['vector_side_words']))
                if i in (33,328):
                    _,v,r,sh,fr=fields(msg)
                    reject(lambda:advance(p,state,i+1,gold(i+1),packet(b'\x01',v,r,sh,fr),atoms=[atoms[i]]))
                max_private=max(max_private,sum(len(x) for x in state.held.values()))
        samples=[]
        n=len(atoms);critical=3*(1<<((n//3).bit_length()-1))-1
        for m,t in sorted({(max(1,target-k),target) for target in [*dates[-2:],critical,n]
                           for k in (1,7,31,127,target//3)}):
            init=srv.attach(m)
            st=attach(p,m,gold(m),init,plan.lanes,cutoff,sealed=True,route=plan)
            tag,selection,lits=decode(init)
            assert not selection
            reject(lambda:attach(p,m,gold(m),encode([tag,b'\x00',lits]),plan.lanes,cutoff,sealed=True,route=plan))
            msg=srv.advance(t)
            dst,fee=advance(p,st,t,gold(t),msg)
            assert dst.trusted==srv.vindex.root() and not fee['routing_bytes']
            reject(lambda:advance(p,st,t,gold(t-1),msg))
            samples.append(dict(m=m,n=t,wire=len(msg),attachment=len(init),
                    old_digest_words=fee['stack_value_words']+fee['old_tail_words']+fee['vector_side_words'],
                    fresh=fee['fresh_words'],nonempty_lanes=len(srv.stacks.rows),nonempty_vector_nodes=len(srv.vindex.nodes)))
        modes[mode]=dict(verified_all_genuine_heads=n,sequence_wire=stats([r[0] for r in sequence]),
            sequence_auxiliary_words=stats([r[1] for r in sequence]),checked_consecutive=ticks,
            measured_python_client_cpu_seconds=cpu,retained_original_and_one_helper_digest=True,
            no_selector_or_color_table=True,palette=plan.lanes,sampled_jumps=samples)
    return dict(case=case,source=auth,low_width=cutoff,modes=modes)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+')
    cli.add_argument('--ticks',type=int,default=512)
    cli.add_argument('--local',type=int,default=0)
    opts=cli.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    for c in opts.cases:
        r=run(c,opts.ticks,opts.local)
        (OUT/(c+'-public-color-'+str(opts.local)+'.json')).write_text(json.dumps(r,indent=2)+'\n')
        print(c,{m:(x['sequence_auxiliary_words'],x['measured_python_client_cpu_seconds']) for m,x in r['modes'].items()},flush=True)
