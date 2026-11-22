"""Validate dyadic age-sensitive successor covers and charge their authenticating catalogue on original release cohorts."""

import argparse
from bisect import bisect_left
from collections import Counter,defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from math import log2
from pathlib import Path

from check_alphabetic_menu_large import sha_meter
from check_run_large_queries import distinct_routes
from check_shared_window_service import open128,wanted
from check_snapshot_hash_archive import source_frames
from flat_sorted_source import INITIAL
from measure_run_source_controls import large_source
from original_extension_indexes import build_case
from check_signed_projection import load
import external_prefix_caps as caps
from shared_window_service import read_questions
import shared_window_codec as codec
from single_successor_source import ROOT
from single_successor_index import Index
from successor_age_covers import Cover,Shelf,build,retained,read
from successor_publication import Archive
from check_successor_geometry import depths


def actual_ages(heads,shelf,final):
    f=len(final.rows);keys=len(final.names)
    continuation=[None]*f;birth=[None]*f;has_seed=[False]*f
    for k,ps in final.by_key.items():
        for j,p in enumerate(ps):
            i=final.occ_id[k,p]
            continuation[i]=final.occ_id[k,ps[j+1]] if j+1<len(ps) else f
            birth[i]=final.head_id[k];has_seed[i]=j>0
    uses=defaultdict(list)
    for v in heads:uses[bisect_left(shelf.times,v.epoch)].append(v)
    distances=depths(len(shelf.covers))
    total=count=worst=excess=combined=combined_excess=seeded=0
    by_cut={}
    for idx,assigned in uses.items():
        c=shelf.covers[idx]
        o=depths(c.count);t=depths(c.keys+1)
        cur=mx=sd=next_i=0
        for v in assigned:
            while next_i<v.count:
                j=next_i;next_i+=1
                distance=o[continuation[j]] if continuation[j]<c.count else t[birth[j]]
                cur+=distance;mx=max(mx,distance);sd=max(sd,distance+has_seed[j])
            if not v.count:continue
            age=v.count.bit_length()  # ceil(log2(p+1))
            by_cut[v.epoch]=dict(age=v.count,cover=c.epoch,old_raw=v.size,point_max=mx,point_plus_seed_max=sd,
                                 catalogue_depth=distances[idx],relative=mx-age)
            total+=cur;count+=v.count;worst=max(worst,mx);seeded=max(seeded,sd)
            excess=max(excess,mx-age);combined=max(combined,mx+distances[idx]);combined_excess=max(combined_excess,mx+distances[idx]-age)
    return dict(historical_positive_queries=count,mean_path=total/count if count else 0,max_path=worst,
                max_point_plus_seed=seeded,max_excess_over_ceil_log_age_plus_one=excess,
                max_point_plus_single_catalogue=combined,max_combined_excess=combined_excess,by_issuance=by_cut)


def run(case,n):
    s=large_source() if n==49152 else open128(case) if n==128 else build_case(case,n)
    ends=[c.size for c in s.views['ordinary'][1:]]
    frames=source_frames(s.raw,s.labels,ends)
    writer=Archive(track_global=False)
    raw_view=s.views['ordinary'];native=s.ordinary.states
    heads=[Cover(0,0,raw_view[0].raw,INITIAL,0,0,writer.occ.root,writer.heads.root)]
    all_rows=[]
    for e,(size,events) in enumerate(zip(ends,frames,strict=True),1):
        all_rows.extend(events);_,a,b=writer.publish(events)
        heads.append(Cover(e,size,raw_view[e].raw,native[e].vm,writer.occ.n,len(writer.birth),a,b))
    final=Index(sorted(all_rows));assert (final.occ.root(),final.term.root())==(heads[-1].occurrences,heads[-1].heads)
    @lru_cache(maxsize=4)
    def at(e):
        v=heads[e]
        if e==len(heads)-1:return final
        a=Index([r for r in final.rows if r[1]<v.size])
        assert (a.occ.root(),a.term.root())==(v.occurrences,v.heads)
        return a
    cohorts={}
    for role in (('ordinary',) if n==49152 else ('ordinary','grouped')):
        if n==49152:
            src=Path('tmp/go-scaled-direct-2026-11-22')
            for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
                cohorts[role,name]=(read_questions(codec.decode((src/name/'request').read_bytes())),caps.decode((src/name/'golden').read_bytes()))
        else:
            from check_extended_source_queries import questions
            for name,many in [('sparse',False),('popular',True)]:
                qs=questions(s,role,many)
                cohorts[role,name]=(qs,[sha256(caps.encode(row)).digest() for row in wanted(s,qs)])
            cohorts[role,'historical']=(s.requests[role],load(s.graph,'answers'))
    result={}
    for mode in ('terminal','dyadic','all'):
        cover=retained(heads,mode);shelf=Shelf(cover)
        if mode=='dyadic':
            assert len(cover)<=1+(len(final.rows)+1).bit_length()-1
            assert sum(c.count+1 for c in cover)<=3*(heads[-1].count+1)
            for old in heads:
                chosen=cover[bisect_left(shelf.times,old.epoch)]
                assert old.count<=chosen.count<2*(old.count+1)
        charges={}
        for (role,name),(q,gold) in cohorts.items():
            policies={}
            for held in (True,False):
                packed,detail=build(s,shelf,at,q,role,held=held)
                wire,_=codec.encode(packed)
                with distinct_routes(),sha_meter() as meter:
                    found,stats=read(s.sources[role],role,q,codec.decode(wire),shelf=shelf if held else None,
                                     catalogue=shelf.tree.root(),count=len(cover))
                assert [sha256(caps.encode(v)).digest() for v in found]==gold
                if not held and not name=='historical':
                    try:read(s.sources[role],role,q,codec.decode(wire),catalogue=bytes(32),count=len(cover))
                    except ValueError:pass
                    else:raise AssertionError('changed rolling-cover catalogue accepted')
                policies['held-roots' if held else 'catalogue']=dict(wire_bytes=len(wire),requests=len(q),
                    cover_ids=[i for i,_,_ in detail],cover_epochs=[cover[i].epoch for i,_,_ in detail],
                    queries_per_cover=[count for _,count,_ in detail],original_issuer_proof=len(packed[3]),original_raw_link=len(packed[4]),
                    raw_output_table_bytes=sum(map(len,packed[6])),outer_catalogue_words=len(packed[2])//32,
                    inner_points=sum(z['successor_points']+z['terminal_points'] for z in stats),
                    inner_siblings=sum(z['point_siblings'] for z in stats),actual_sha_blocks=meter['blocks'],sha256=sha256(wire).hexdigest())
            charges[role+'-'+name]=policies
        age=actual_ages(heads,shelf,final)
        result[mode]=dict(retained_epochs=[v.epoch for v in cover],raw_sizes=[v.size for v in cover],
            retained_occurrences_independent=sum(v.count for v in cover),retained_terminal_slots_independent=sum(v.keys+1 for v in cover),
            full_perfect_digest_slots_independent=sum(2*v.count-v.count.bit_count()+2*(v.keys+1)-(v.keys+1).bit_count() for v in cover),
            share_chronological_digest_slots_once=2*len(final.rows)-len(final.rows).bit_count(),
            catalogue_root=shelf.tree.root().hex(),age=age,sessions=charges)
        print(case,n,mode,len(cover),age['max_excess_over_ceil_log_age_plus_one'],age['max_combined_excess'],
              {k:(v['held-roots']['wire_bytes'],v['catalogue']['wire_bytes']) for k,v in charges.items()},flush=True)
    area=ROOT/(case+str(n));area.mkdir(exist_ok=True,parents=True)
    (area/'ages.json').write_text(json.dumps(dict(raw_records=n,original_signed_size=s.sources['ordinary'][2],
        provenance='Roots computed from the signed original and compared with native-source transitions. The cover catalogue itself is an explicit held experimental root, not a new succinct receipt.',
        held_original_sizes=[0,16,20,128] if n==49152 else [0,*ends],policies=result),indent=2)+'\n')


def kraft(p):
    by_band={}
    for n in range(1,p+1):by_band[(n+1).bit_length()-1]=n
    covers=sorted(by_band.values());k=len(covers)
    tables={n:depths(n+1) for n in covers};outer=depths(k)
    free=single=0.0;highest=0
    for i in range(1,p+1):
        choices=[(j,tables[n][i]) for j,n in enumerate(covers) if n>=i]
        inner=min(d for j,d in choices);joint=min(d+outer[j] for j,d in choices)
        free+=2**(-inner);single+=2**(-joint);highest=max(highest,joint-log2(i))
    harmonic=sum(1/i for i in range(1,p+1))
    assert free<=k+1e-9 and single<=1+1e-9 and highest+1e-9>=log2(harmonic)
    return dict(keys=p,effective_roots=k,inner_kraft_sum=free,concatenated_kraft_sum=single,
                largest_observed_additive_joint_depth=highest,harmonic_lower_bound=log2(harmonic))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
    (ROOT/'age-kraft.json').write_text(json.dumps([kraft(n) for n in (16,256,4096,16384)],indent=2)+'\n')
