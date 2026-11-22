"""Price three guarded-key layouts on original signed and replayed historical window workloads."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from math import log2,sqrt
from pathlib import Path

import check_shared_window_service as shared
from check_snapshot_hash_archive import source_frames
import colored_frequency_service as menus
from compact_snapshot_hash import compact
from ct_balance_log import route
import external_prefix_caps as caps
import flat_sorted_source as flat
from frequency_range_layout import FrequencyLayout
from original_extension_indexes import build_case
import pascal_packed_archive_link as equivalent
from pascal_range_index import Layout,exact_height
from price_online_range_covers import answer_hashes,source_receipts
from rfc_catalog_query import consistency_path,verify_consistency
import shared_window_codec as codec
from snapshot_hash_archive import Archive,Head,read


def normalized(qs):
    return [(route(q[3]),q[4],q[5],q[6]) for q in qs]


def menu_session(family,size,qs,truth,raw,*,one=None,held=False):
    pack,stats=menus.build(family,size,qs,raw,one=one,held_roots=held)
    roots=[l.digest for l in family.layouts]
    n=family.layouts[0].count
    pinned=tuple(roots) if held else menus.catalog(size,n,roots)
    wire,_=codec.encode(pack)
    answers=menus.read(size,n,pinned,qs,codec.decode(wire),held_roots=held)
    assert answer_hashes(answers)==truth
    if qs and any(lo<hi for _,lo,hi,_ in qs) and not held:
        bad=bytes([pinned[0]^1])+pinned[1:]
        try:
            menus.read(size,n,bad,qs,codec.decode(wire))
        except ValueError:
            pass
        else:
            raise AssertionError('unapproved frequency catalogue accepted')
    return dict(wire=len(wire),**stats)


def one_session(view,head,qs,truth,raw):
    plain=view.prove(qs,raw)
    wire,_=codec.encode(compact(head,qs,plain))
    assert answer_hashes(read(head,qs,codec.decode(wire)))==truth
    return dict(wire=len(wire),native_hidden=sum(isinstance(t,list) and t[0]==0 for t in plain[1]),
                native_joins=sum(t==2 for t in plain[1]),raw_size=head.size)


def reports(family,exact,base,qs,truth,raw):
    actual=base.heads[-1]
    size,n=actual.size,actual.count
    early=bisect_left([h.size for h in base.heads],max((q[2] for q in qs),default=0))
    e=base.snapshot(early)
    singles=[menu_session(family,size,qs,truth,raw,one=i) for i in range(3)]
    return dict(queries=len(qs),per_key=menu_session(family,size,qs,truth,raw),
                all_three_already_held=menu_session(family,size,qs,truth,raw,held=True),
                best_one_of_three=min(singles,key=lambda x:x['wire']),single_menu_choices=singles,
                ordinary_current=one_session(base.snapshot(len(base.heads)-1),actual,qs,truth,raw),
                ordinary_earliest=one_session(e,e.head,qs,truth,raw),
                one_exact_current=one_session(exact,Head(size,n,exact.digest,None),qs,truth,raw))


def profile(family):
    sizes=[b-a for a,b in family.groups]
    n=sum(sizes)
    return dict(occurrences=n,keys=len(sizes),largest=max(sizes,default=0),global_optimum=exact_height(n),
                worst_extended_group=family.worst(),
                log_frequency_mass=log2(sum(s*sqrt(log2(2+s)) for s in sizes)) if n else 0,
                distinct_native_roots=len({l.digest for l in family.layouts}))


def small(case,end):
    s=build_case(case,end)
    base=Archive()
    m=flat.Material(s,base)
    held,receipt=source_receipts(s,m,base,case,end)
    qs=s.requests['ordinary']
    gold=shared.load(s.graph,'answers')
    by_ep=defaultdict(list)
    for j,q in enumerate(qs):
        by_ep[q[0]].append(j)
    rows=[]
    cuts=[]
    for i,head in enumerate(base.heads):
        if i:
            rows.extend(m.records[i-1])
        f=FrequencyLayout(rows)
        links=[]
        for layout in f.layouts:
            target=menus.OriginalLayoutView(layout,head.size,base)
            proof=equivalent.build(base.snapshot(i),target)
            assert equivalent.read(held[i],proof)==(head.count,layout.digest)
            links.append(proof)
        combined,_=codec.encode([b'FKsrc001',links])
        ids=by_ep[i]
        for p,h,issuer in {(qs[j][1],qs[j][2],qs[j][-1]) for j in ids}:
            assert s.views['ordinary'][i].mapping==issuer
            verify_consistency(p,held[i].size,h,held[i].raw,consistency_path(s.tree.at(held[i].size),p))
        requests=normalized([qs[j] for j in ids])
        truth=[gold[j] for j in ids]
        amount=menu_session(f,head.size,requests,truth,s.raw)
        cuts.append(dict(raw_size=head.size,verified_old_queries=len(ids),source_rebracket_raw=sum(map(len,links)),
                         source_rebracket_wire=len(combined),actual_batched_windows=amount,**profile(f)))
    w={}
    old=base.heads[-1]
    exact=Layout(rows,mode='exact')
    for label,(ids,extra) in shared.workloads(s,case).items():
        if ids is None:
            q=extra
            truth=answer_hashes(shared.wanted(s,q))
        else:
            q=[qs[j] for j in ids]
            truth=[gold[j] for j in ids]
        w[label]=reports(f,exact,base,normalized(q),truth,s.raw)
    return dict(case=case,end=end,approved_BH_receipt_sha256=receipt,verified_prior_roles=['ordinary','grouped'],
                end_postings=old.count,cuts=cuts,workloads=w)


def large():
    import check_scaled_go_trace as public
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    source=Path('tmp/go-scaled-direct-2026-11-22')
    raw,tree,labels,bank,views,_,_=public.build(source,save=False)
    del bank
    frames=source_frames(raw,labels,CALENDAR)
    base=Archive()
    for size,batch in zip(CALENDAR,frames,strict=True):
        base.publish(size,batch)
    rows=[r for frame in frames for r in frame]
    freq=FrequencyLayout(rows)
    exact=Layout(rows,mode='exact')
    w={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        q=read_questions(codec.decode((source/name/'request').read_bytes()))
        assert all(tree.at(r[1]).root==r[2] and views[r[0]].mapping==r[-1] for r in q)
        truth=caps.decode((source/name/'golden').read_bytes())
        w[name]=reports(freq,exact,base,normalized(q),truth,raw)
    return dict(case='large-go',end=len(raw),held_original_application_sizes=[0,16,20,128],
                final_profile=profile(freq),workloads=w)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int,nargs='?')
    p.add_argument('--out',type=Path,default=Path('tmp/age-adaptive-covers-2026-11-22'))
    a=p.parse_args()
    result=large() if a.case=='large' else small(a.case,a.end)
    a.out.mkdir(exist_ok=True,parents=True)
    file=a.out/(a.case+str(a.end or '')+'-colors.json')
    file.write_text(json.dumps(result,sort_keys=True)+'\n')
    print(file)
