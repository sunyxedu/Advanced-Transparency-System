"""Recover future capacities from fixed-k archived shapes without giving their intended k to the decoder."""

from bisect import bisect_left
from collections import Counter
import json

from check_reusable_native_panel import AREA,FIXED
from external_prefix_caps import decode
from legacy_posting_capacity import recover
from packed_digit_runs import require
from vindex_signed_extension import AREA as SOURCE,CUTS


def audit():
    material,_,cases,_=decode((AREA/'panel.cbor').read_bytes());refs,_=decode((AREA/'confirmed.cbor').read_bytes());history=decode((SOURCE/'mapped.cbor').read_bytes())[1]
    cache={};stats={name:Counter() for name in FIXED};base={name:Counter() for name in FIXED};touched=0;examples={}
    for c in cases:
        name=c['key'].encode();old=c['old'];i=CUTS.index(old);n=c['old_n'];known=refs[name];ps=history[name]
        for form in FIXED:
            packet=material[c['arms'][form]];token=(packet,known[i],old);counter=stats[form]
            if token not in cache:
                opened,v=recover(known[i],0,old,packet);cache[token]=opened
                for k in ('syntaxes','hashable','authenticated','native_joins'):base[form][k]+=getattr(v,k)
                base[form]['unique_old_records']+=1
                base[form]['largest_qualifying_interpretation_count']=max(base[form]['largest_qualifying_interpretation_count'],v.authenticated)
            opened=cache[token];cap=opened.max_appends;require(cap is None or cap>=c['requested'],'original intended k did not qualify without a target argument')
            state=opened.resume();seen=0;used=0
            for j in range(i+1,len(CUTS)):
                t=CUTS[j];k=bisect_left(ps,t)-n
                if cap is not None and k>cap:break
                root=state.advance(t,ps[n+seen:n+k]);require(root==known[j],'an automatically decoded old proof returned a different actual native later root')
                counter['additional_release_roots_beyond_published_budget']+=k>c['requested'];touched+=1;used+=1;seen=k
            require(used>=len(c['dates']),'failed a planned original historical target')
            counter['cases']+=1;counter['unbounded_count']+=cap is None;counter['extra_capacity']+=cap is None or cap>c['requested']
            counter['capacity_above_upa']+=c['capacity'] is not None and (cap is None or cap>c['capacity'])
            counter['capacity_below_upa']+=cap is not None and (c['capacity'] is None or cap<c['capacity'])
            if c['cohort']=='observed' and name==b'github.com/aws/aws-sdk-go' and old==163840:examples[form]=dict(bytes=len(packet),capacity=cap)
    sample=next(c for c in cases if c['cohort']=='observed' and c['old_n']>10)
    sample_root=refs[sample['key'].encode()][CUTS.index(sample['old'])]
    rejected=0
    for form in FIXED:
        actual=material[sample['arms'][form]]
        for root,data in [(bytes(32),actual),(sample_root,actual[:-1]),(sample_root,actual+b'x')]:
            try:recover(root,0,sample['old'],data)
            except ValueError:rejected+=1
            else:raise ValueError('unrelated or incomplete prior evidence was accepted')
    record=dict(rejected=rejected,real_target_checks=touched,unique_old_scope_and_payloads=len(cache),candidates={f:dict(v) for f,v in base.items()},trusted_original_cases={f:dict(v) for f,v in stats.items()},aws=examples)
    (AREA/'automatic-legacy.json').write_text(json.dumps(record,indent=2)+'\n');print(record,flush=True)


if __name__=='__main__':audit()
