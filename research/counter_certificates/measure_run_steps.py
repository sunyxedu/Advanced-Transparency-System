"""Compare the literal, root-only update certificates for opaque OSlot and coordinate-run histories."""

import argparse
from collections import Counter
import json

from check_alphabetic_menu_large import sha_meter
from check_run_source_proof import ROOT
from check_shared_window_service import open128
import external_prefix_caps as caps
from measure_run_source_controls import large_source,source_manifest
import online_slot_dictionary as slots
from original_extension_indexes import build_case
import run_position_source as runs
import run_position_step as current
from shared_manifest_source import stored_frame


def run(case,n):
    s=large_source() if n==49152 else open128(case) if n==128 else build_case(case,n)
    material=runs.Material(s)
    original=slots.Source('ordinary',s.sources['ordinary'])
    seq=current.transcript(s,original,material)
    slot_index=slots.Publisher(original,s.catalogues['ordinary'],s.tree,s.raw)
    old_coord,old_slot=current.GENESIS,slots.genesis(original)
    first=True
    counts=Counter()
    for t,(m,(wire,w)) in enumerate(zip(source_manifest(s),seq,strict=True),1):
        h,nodes=stored_frame(s,t-1,m.base,m.base+m.count,rows=True)
        scope,slotwire,slotwork=slot_index.publish(m,nodes)
        with sha_meter() as sh:
            checked=slots.advance(original,old_slot,slotwire)
        assert checked==scope
        with sha_meter() as rh:
            updated=current.advance(original,old_coord,wire)
        if first and w['historical_cells']:
            fields=caps.decode(wire)
            fields[6]=fields[6][:-1]+bytes([fields[6][-1]^1])
            try: current.advance(original,old_coord,caps.encode(fields))
            except ValueError: first=False
            else:raise AssertionError('different prior skew cell accepted')
        old_coord,old_slot=updated,scope
        counts.update(w)
        counts['coordinate_joint_bytes']+=len(wire)
        counts['OSlot_joint_bytes']+=len(slotwire)
        counts['coordinate_verify_SHA_blocks']+=rh['blocks']
        counts['OSlot_verify_SHA_blocks']+=sh['blocks']
        counts['OSlot_prior_cell_bytes']+=slotwork['old_cells']
        counts['OSlot_prior_frontier_bytes']+=slotwork['old_keys']
        counts['OSlot_map_bytes']+=slotwork['patricia']
    if n==49152:
        assert not first
    result=dict(case=case,records=n,frames=len(seq),complete=True,
                native_authority='computed large BI over signed source, held through 128' if n==49152 else 'stock BI and genuine original signed link',
                changed_actual_prior_cell_rejected=not first,charges=dict(counts))
    path=ROOT/(case+str(n))/'incremental-OSlot.json'
    path.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
