"""Check actual root-only one-anchor updates on native original releases, including source group integrity."""

import argparse
from collections import Counter
import json
from pathlib import Path

from check_alphabetic_menu_large import sha_meter
from check_run_source_proof import ROOT as mapped
from check_shared_window_service import open128
import external_prefix_caps as caps
from flat_sorted_source import opened_group
from measure_run_source_controls import large_source,source_manifest
import online_slot_dictionary as native
from original_extension_indexes import build_case
from shared_manifest_source import stored_frame
from single_successor_source import ROOT
from successor_publication import Archive
import successor_update as update


def run(case,n):
    s=large_source() if n==49152 else open128(case) if n==128 else build_case(case,n)
    m=source_manifest(s)
    true=native.Source('ordinary',s.sources['ordinary'])
    old=update.genesis(s.trust.rules().initial_vm)
    a=Archive(track_global=False);steps=[];total=Counter()
    fail=set()
    for i,t in enumerate(m,1):
        _,nodes=stored_frame(s,i-1,t.base,t.base+t.count,rows=True)
        wire,work=update.propose(true,s.catalogues['ordinary'],a,old,i,t,nodes)
        with sha_meter() as sh:
            new=update.advance(true,old,wire)
        triples=[(k,p,h) for k,node in nodes for p,h in opened_group(node)]
        _,occ,heads=a.publish(triples)
        assert (new.occurrences,new.heads,new.count,new.keys)==(occ,heads,a.occ.n,len(a.birth))
        vals=caps.decode(wire)
        for field in (2,3,4,5,6,7):
            if field in fail or not vals[field]:continue
            altered=list(vals)
            if field==2:altered[2]=[b'invalid original source',b'']
            elif field==5:
                if not altered[5]:continue
                entry=list(altered[5][0]);entry[4]=bytes([entry[4][0]^1])+entry[4][1:]
                altered[5]=[entry,*altered[5][1:]]
            else:b=altered[field];altered[field]=b[:-1]+bytes([b[-1]^1])
            try:update.advance(true,old,caps.encode(altered))
            except (ValueError,IndexError):fail.add(field)
            else:raise AssertionError('altered original transition accepted')
        old=new
        work.update(received_bytes=len(wire),sha_blocks=sh['blocks'],emitted=len(triples))
        steps.append(work);total.update(work)
    out=ROOT/(case+str(n))
    # Independent native BH-adapter evaluation equals all historical hash-only transitions.
    expected=(out/'per-key/expected').read_bytes()
    assert expected[-64:]==old.occurrences+old.heads
    assert {2,4,5}<=fail
    stats=dict(native_authority='measured 49k BI projection, independently certified through 128' if n==49152
               else 'genuine original BI receipt and signed source',records=n,steps=steps,total=dict(total),
               altered_nonempty_fields_rejected=sorted(fail),terminal_attestation_matches=True,
               terminal_source_receipt=(out/'per-key/receipt').is_file())
    (out/'root-only-updates.json').write_text(json.dumps(stats,indent=2)+'\n')
    print(case,n,dict(total),fail,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
