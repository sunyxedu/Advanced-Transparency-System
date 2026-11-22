"""Realize worst-case key windows and check concrete native SHA compression and source pins."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import alphabetic_layout_menu as menu
import alphabetic_source as service
import check_alphabetic_large as large
from check_alphabetic_menu_large import sha_meter
import check_scaled_go_trace as scaled
import check_shared_window_service as original
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import positive_group_opening as direct
from scaled_go_direct_source import CALENDAR,original as go_source
from shared_window_service import release
import shared_window_codec as wire
import weighted_group_dictionary as keytree
import weighted_occurrence_profile as tariff


def test(case,root):
    is_large=case=="large"
    if is_large:
        inputs=Path("tmp/go-scaled-direct-2026-11-22")
        rows,tree,labels,_,views,_,_=scaled.build(inputs)
        trust=go_source()[0]
        s=SimpleNamespace(trust=trust,views={"ordinary":list(views.values())},raw=rows,labels=labels)
        ends=CALENDAR
    else:
        s=original.open128(case)
        rows,labels=s.raw,s.labels
        ends=[v.size for v in s.views["ordinary"][1:]]
    a=service.Publisher(s)
    facts,verified=large.source_oracle(s.trust,rows,labels,ends)
    heights,base=tariff.key_histories(a.roots,facts)
    cat=a.menu
    xs=tariff.positive_parts(base)
    costs=[v+(xs[j] if j<len(xs) else 0) for j,v in enumerate(cat.prices)]
    n=sum(node.ref.count for node in a.roots.values())
    kk=range(1,n+1)
    optimum=tariff.costs(costs,kk)
    worst=tariff.costs(tariff.positive_parts(base+tariff.outer(heights,None)),kk)
    gap=[b-x for b,x in zip(worst,optimum,strict=True)]
    index=gap.index(max(gap))
    k=index+1
    req,actual=direct.worst_positions(a,None,k)
    assert actual==worst[index] and sum(map(len,req.values()))==k
    planned=min(range(len(costs)),key=lambda t:t*k+costs[t])
    variant=cat.tiers[planned]
    sample={p:rows[p] for points in req.values() for p in points}
    leaves={p:TreeHash.leaf(v) for p,v in sample.items()}
    reports={}
    for name,top,expected,weighted,digest in (
            ("balanced",None,worst[index],False,verified[0]),
            ("unit",None,None,True,verified[1]),
            ("optimal-tariff",variant,optimum[index],True,keytree.root(cat.at(variant)))):
        raw=direct.prove(a,req,rows,weighted=weighted,index=top)
        wire_bytes=len(wire.encode(raw)[0])
        with sha_meter() as measured:
            direct.read_digest(len(a.keys),digest,req,*raw[:2],leaves,weighted=weighted)
        if name=="balanced":
            assert measured["blocks"]==expected
        elif expected is not None:
            assert measured["blocks"]<=expected
        assert direct.read(len(a.keys),digest,req,raw,weighted=weighted)==sample
        totals=dict(native_compression_blocks=measured["blocks"],native_hashes=measured["calls"],
                    preheld_tree_packet=wire_bytes,posting_wire=len(raw[1]),ordered_directory=len(raw[0]))
        if top is not None:
            path=cat.opening(top)
            verify=lambda value:menu.check(cat.tree.root(),len(cat.ids),path,value)
            assert direct.read(len(a.keys),None,req,raw,weighted=True,verify_root=verify)==sample
            totals['with_layout_catalogue']=len(wire.encode([[path,raw[0]],*raw[1:]])[0])
        reports[name]=totals
    received={}
    if not is_large:
        keys={route(name):name for names in labels for name in names}
        epoch=len(ends)
        folder=root/'menu'
        image=(folder/'alphabetic_source.id').read_text().strip()
        for kind in ('ordinary','grouped'):
            _,raw,old=release(kind,s.views[kind][epoch])
            qs=[[epoch,a.size,raw,keys[key],p,p+1,False,old] for key,points in sorted(req.items()) for p in points]
            # Also request one true non-issued raw prefix containing its already authenticated positive.
            if qs and min(q[4] for q in qs)+1<a.size:
                q=min(qs,key=lambda q:q[4]).copy()
                q[1]=q[4]+1
                q[2]=s.tree.at(q[1]).root
                qs.append(q)
            context=caps.encode([(folder/case/'receipt').read_bytes(),service.compact_claim(kind,s.sources[kind],qs),s.signature])
            b=service.build_positive(s,a,kind,qs,layout_index=variant)
            raw,_=wire.encode(b)
            decoded=wire.decode(raw)
            assert service.cold(kind,s.trust,image,s.images[kind],s.host,s.notes,qs,context,decoded)[0]==tuple(original.wanted(s,qs))
            broken=[*decoded]
            broken[4]=[bytes([decoded[4][0][0]^1])+decoded[4][0][1:],*decoded[4][1:]]
            prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
            approved=service.join_claims(kind,s.trust,s.images[kind],prior,(folder/case/'expected').read_bytes(),s.signature,s.notes)
            try:
                service.read(kind,approved,qs,broken)
            except ValueError:
                pass
            else:
                raise AssertionError("changed original occurrence bytes accepted")
            received[kind]=dict(full_cold=len(context)+len(raw),positive_queries=len(qs))
    return dict(case=case,global_occurrences=n,selected=k,distinct_keys=len(req),distinct_positions=len(sample),
                minimum_worst=optimum[index],baseline_worst=worst[index],raw_body_bytes=sum(map(len,sample.values())),
                raw_hash_blocks=sum((len(v)+73)//64 for v in sample.values()),costs=reports,genuine_cold=received)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("go","sabre","large"))
    p.add_argument("root",type=Path)
    a=p.parse_args()
    print(json.dumps(test(a.case,a.root),sort_keys=True))
