"""Charge opaque and original-body-supplied gaps for the one-stack native F-MMB verifier."""

import argparse
import json
from pathlib import Path

from check_mmb_client_stacks import CAPTURE,OUT,source
from mmb_client_terms import CausalSource,Profile
from packed_digit_runs import require
from threshold_forward_gap import cold,offers,read
from threshold_forward_verifier import Server,bootstrap,open_boot


def check(case,B):
    atoms,dates,auth=source(case,None)
    table=(CAPTURE/(case+'-f-mmb.roots')).read_bytes()
    full=CausalSource(Profile('forward'))
    for n,v in enumerate(atoms,1):
        require(full.append(v)==table[32*(n-1):32*n],'wrong original historical native root')
    n=len(atoms)
    last_high=3*(1<<((n//3).bit_length()-1))-1
    intervals={(max(1,t-k),t) for t in (last_high,n,*dates[-2:]) for k in (1,2,7,31,127,n//4)
               if t>=2 and t<=n}
    records=[]
    for m,t in sorted(intervals):
        init=bootstrap(full,m,B);state=open_boot(m,full.root(m),B,init)
        expected=Server(full,B,t).state
        for supplied in (False,True):
            arms=offers(full,state,t,atoms,supplied=supplied,allow_replay=t-m<=256)
            good={tag:len(w) for tag,w in arms
                  if read(state,t,full.root(t),w,atoms=atoms[m:t] if supplied else None)==expected}
            require(len(good)==len(arms),'failed arbitrary gap or continuation state')
            for _,wire in arms:
                try:read(state,t,bytes(x^1 for x in full.root(t)),wire,atoms=atoms[m:t] if supplied else None)
                except ValueError:continue
                raise ValueError('accepted forged completion')
            records.append(dict(m=m,n=t,k=t-m,held_old_source=True,external_atom_digests_supplied=supplied,
                native_cold_only_bytes=len(cold(full,m,t,supplied)),optional_old_bootstrap_bytes=len(init),
                verified_complete_wires=good))
    return dict(case=case,B=B,raw=auth,checked_all_held_roots=n,offers=records,
                semantics='Known old root, chronology and held helper. The restart and sequential arms both give the true new helper for the next original request.')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+')
    parser.add_argument('--B',type=int,default=8)
    args=parser.parse_args()
    for case in args.cases:
        d=check(case,args.B)
        (OUT/(case+'-threshold-gaps.json')).write_text(json.dumps(d,indent=2)+'\n')
        print(case,len(d['offers']),flush=True)
