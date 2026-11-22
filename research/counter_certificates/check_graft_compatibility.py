"""Cross-check joint threshold obstructions and construct lower certificates on original key catalogues."""

import argparse
import json
from pathlib import Path
from random import Random
from types import SimpleNamespace

import alphabetic_source as service
from check_alphabetic_large import source_oracle
from check_weighted_graft_menu import marginals,trees
import check_scaled_go_trace as scaled
import check_shared_window_service as existing
import compatible_graft_layouts as joint
from scaled_go_direct_source import original
import weighted_occurrence_profile as tariff


def small():
    rng=Random(1123)
    cases=0
    for n in range(2,8):
        for _ in range(45):
            h=tuple(3*rng.randrange(5)+3 for _ in range(n))
            cuts=tuple(sorted(rng.sample(range(3,25),rng.randrange(2,5))))
            profiles=[marginals(t,h,2) for t in trees(0,n)]
            xs=[[sum(max(0,p-j) for p in v) for j in cuts] for v in profiles]
            conflict=min(map(sum,xs))>sum(map(min,zip(*xs,strict=True)))
            assert joint.interval_conflict(h,cuts)==conflict
            assert bool(joint.find_conflict(h,cuts,n))==conflict
            cases+=1
    return dict(exact_instances=cases)


def test(case,source):
    if case=='large':
        raw,_,labels,_,views,_,_=scaled.build(source,save=False)
        s=SimpleNamespace(raw=raw,labels=labels,views={'ordinary':list(views.values())},trust=original()[0])
    else:
        s=existing.open128(case)
    ends=[x.size for x in s.views['ordinary'][1:]]
    a=service.Publisher(s,minimize_menu=True)
    facts,_=source_oracle(s.trust,s.raw,s.labels,ends)
    h,hist=tariff.key_histories(a.roots,facts)
    base=tariff.positive_parts(hist)
    n=sum(x.ref.count for x in a.roots.values())
    result=joint.incompatibility(h,base,a.menu.prices,n,run_limit=8 if case=='large' else len(h))
    result.update(keys=len(h),occurrences=n,retained_roots=len(a.menu.ids),candidate_cover=a.menu.cover_stats)
    assert result['minimum_roots_at_least']<=len(a.menu.ids)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large','small'))
    p.add_argument('--source',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(small() if a.case=='small' else test(a.case,a.source),sort_keys=True))
