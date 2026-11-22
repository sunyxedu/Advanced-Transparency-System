"""Measure the certification witness needed for coordinates, compared with full original group openings."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from check_scaled_go_trace import build
from check_shared_window_service import open128
from original_extension_indexes import build_case
from run_position_projection import Work,decode,reveal
from shared_manifest_source import stored_frame


AREA=Path('tmp/run-source-control-2026-11-22')


def project(s):
    work=Work()
    metrics=Counter()
    previous={}
    views=s.views['ordinary']
    for i,(a,b) in enumerate(zip(views,views[1:])):
        header,rows=stored_frame(s,i,a.size,b.size,rows=True)
        prior=s.ordinary.states[i].vm
        assert sha256(b'CPCHAIN1'+prior+header.statement).digest()==s.ordinary.states[i+1].vm
        for k,node in rows:
            proof=reveal(node)
            runs=decode(node.ref,proof,work)
            metrics['groups']+=1
            metrics['occurrences']+=node.ref.count
            metrics['ambiguous_groups']+=bool(proof)
            metrics['coordinate_witness_bytes']+=len(proof)
            metrics['within_group_runs']+=len(runs)
            metrics['all_appended_runs']+=len(runs)-(k in previous and previous[k]+1==runs[0][0])
            previous[k]=runs[-1][1]
    f,g=metrics['occurrences'],metrics['groups']
    return dict(**metrics,keys=len(previous),raw_records=views[-1].size,issuances=len(views)-1,
                ambiguous_forks=work.forks,opaque_hashes=work.cuts,coordinate_fields=work.coordinates,
                coord_projection_sha_blocks=3*work.forks,full_opening_sha_blocks=f+3*(f-g),
                flat_value_and_position_bytes=40*f)


def big():
    from types import SimpleNamespace
    rows,tree,labels,bank,views,_,summary=build(Path('tmp/go-scaled-direct-2026-11-22'),save=False)
    trust=SimpleNamespace(policy=bytes.fromhex(summary['signed_policy']))
    # Retained BI tapes prove the manifest headers. Build original per-group node handles from signed raw preimages.
    return SimpleNamespace(ordinary=bank,raw=rows,labels=labels,tree=tree,trust=trust,
                           views={'ordinary':list(views.values())})


if __name__=='__main__':
    AREA.mkdir(exist_ok=True,parents=True)
    out={}
    for name,instance in [('go128',lambda:open128('go')),('sabre128',lambda:open128('sabre')),
                          ('go144',lambda:build_case('go',144)),('sabre464',lambda:build_case('sabre',464)),
                          ('go49152',big)]:
        out[name]=project(instance())
        print(name,out[name],flush=True)
    (AREA/'projection.json').write_text(json.dumps(out,indent=2)+'\n')
