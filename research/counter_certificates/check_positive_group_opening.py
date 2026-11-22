"""Realize worst-case key windows and check concrete native SHA compression and source pins."""

import argparse
from base64 import b64encode
from collections import defaultdict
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
from shared_window_service import read_questions
import scaled_go_trace_service as original_trace
import weighted_group_dictionary as keytree
import weighted_occurrence_profile as tariff


def test(case,root,prune=False,existing=False,emit=None):
    is_large=case=="large"
    if is_large:
        inputs=Path("tmp/go-scaled-direct-2026-11-22")
        rows,tree,labels,_,views,positions,_=scaled.build(inputs,save=False)
        trust=go_source()[0]
        s=SimpleNamespace(trust=trust,views={"ordinary":list(views.values())},raw=rows,labels=labels)
        ends=CALENDAR
    else:
        s=original.open128(case)
        rows,labels=s.raw,s.labels
        ends=[v.size for v in s.views["ordinary"][1:]]
    a=service.Publisher(s,minimize_menu=prune)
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
    if existing:
        if is_large:
            q=read_questions(wire.decode((inputs/'previous-210'/'request').read_bytes()))
            answers=original_trace.truth(positions,rows,q)
        else:
            q=[s.requests["ordinary"][i] for i in original.workloads(s,case)["sparse-256"][0]]
            answers=original.wanted(s,q)
        targets=defaultdict(set)
        for row,values in zip(q,answers,strict=True):
            if values:
                targets[route(row[3])].update(p for p,_ in values)
        req={key:sorted(values) for key,values in targets.items()}
        k=sum(map(len,req.values()))
        index=k-1
    else:
        index=gap.index(max(gap))
        k=index+1
        req,actual=direct.worst_positions(a,None,k)
        assert actual==worst[index] and sum(map(len,req.values()))==k
    variant=cat.select(k,xs)
    sample={p:rows[p] for points in req.values() for p in points}
    leaves={p:TreeHash.leaf(v) for p,v in sample.items()}
    reports={}
    layout_inputs={}
    for name,top,expected,weighted,digest in (
            ("balanced",None,worst[index],False,verified[0]),
            ("unit",None,None,True,verified[1]),
            ("optimal-tariff",variant,optimum[index],True,keytree.root(cat.at(variant)))):
        raw=direct.prove(a,req,rows,weighted=weighted,index=top)
        wire_bytes=len(wire.encode(raw)[0])
        with sha_meter() as measured:
            direct.read_digest(len(a.keys),digest,req,*raw[:2],leaves,weighted=weighted)
        if name=="balanced" and not existing:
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
        if emit is not None:
            posting=b64encode(raw[1]).decode()
            layout_inputs[name]=dict(root=digest.hex(),weighted=weighted,directory=b64encode(raw[0]).decode(),
                                     expected_blocks=measured["blocks"])
            if top is not None:
                number,path=cat.opening(top)
                layout_inputs[name]["catalogue"]=dict(root=cat.tree.root().hex(),count=len(cat.ids),index=number,
                                                     siblings=[v.hex() for v in path])
    if emit is not None:
        artifact=dict(case=case,population=n,directory_count=len(a.keys),selected=k,posting=posting,layouts=layout_inputs,
                      requested=[dict(key=key.to_bytes(32,"big").hex(),positions=pts) for key,pts in sorted(req.items())],
                      records=[dict(position=p,body=b64encode(b).decode()) for p,b in sorted(sample.items())])
        emit.parent.mkdir(parents=True,exist_ok=True)
        emit.write_text(json.dumps(artifact,separators=(',',':'))+'\n')
    received={}
    if not is_large:
        keys={route(name):name for names in labels for name in names}
        epoch=len(ends)
        folder=root/('compact' if prune else 'menu')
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
    return dict(case=case,workload="existing-positive-cells" if existing else "balanced-worst",global_occurrences=n,selected=k,distinct_keys=len(req),distinct_positions=len(sample),
                minimum_worst=optimum[index],baseline_worst=worst[index],raw_body_bytes=sum(map(len,sample.values())),
                raw_hash_blocks=sum((len(v)+73)//64 for v in sample.values()),costs=reports,genuine_cold=received)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("go","sabre","large"))
    p.add_argument("root",type=Path)
    p.add_argument("--prune",action="store_true")
    p.add_argument("--existing",action="store_true")
    p.add_argument("--emit",type=Path)
    a=p.parse_args()
    print(json.dumps(test(a.case,a.root,a.prune,a.existing,a.emit),sort_keys=True))
