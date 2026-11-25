"""Strong ordinary VIndex v1 multi-point control on preexisting original native map roots."""

from bisect import bisect_left
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import json
import sys

from bench_split_native_service import opened
from bench_vindex_dated_storage import Original
from carry_splice_reader import unpack
from catalog_returned_runs import positions,unpositions
from check_bounded_native_service import OUT as BOUNDED
from check_carry_splice_source import compress
from check_catalog_splice_source import OUT as PRIOR
from check_cumulative_catalog_control import ticket
from check_multikey_incidence import AREA,records_for
from check_signed_mpt_projection import AREA as SIDE
from check_signed_native_hard import raw_sides
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from multikey_incidence_merkle import active
from native_bounded_custody import Cache
from native_bounded_proof import ordinary,prove
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_cold_public import decode_increasing,encode_increasing
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import SourceValues,verify_lookup
from vindex_history import Opening,leaf,verify_positions,verify_raw_records


def opening(v):
    return [v.before,encode_increasing(v.hits),v.after,b"".join(v.hidden),v.ops]


def checked(value,t,lo,hi,last,record):
    p,tape,q,blob,ops=record
    require(type(blob)is bytes and len(blob)%32==0,"incomplete VIndex native sides")
    v=Opening(p,tuple(decode_increasing(tape)),q,tuple(blob[i:i+32] for i in range(0,len(blob),32)),ops)
    return list(verify_positions(value,0,t,lo,hi,last,v))


def value_proofs(db,epoch,t,names,requests):
    grouped=defaultdict(list)
    for k,l,h,last in requests:
        if l<h:grouped[k].append((l,h,last))
    out=[]
    for k in names:
        data=ticket(db,epoch,k)
        if data is None: out.append(None);continue
        jobs=grouped[k]
        low=min(v[0] for v in jobs);high=max(v[1] for v in jobs)
        every=[0,[opening(db.window(data,l,h,last)) for l,h,last in jobs]]
        band=[1,opening(db.window(data,low,high,False))]
        all_values=list(db.window(data,0,t,False).hits)
        form,tape=positions(all_values,0,t)
        entire=[2,len(all_values),form,tape]
        out.append(min((every,band,entire),key=lambda q:len(compress(q)[0])))
    return out


def equivalent(values,names,questions):
    labels={};alias={};reps=[]
    for k in names:
        h=values[k]
        if h not in labels:
            labels[h]=k;reps.append(k)
        alias[k]=labels[h]
    return reps,[(alias.get(k,k),lo,hi,last) for k,lo,hi,last in questions]


def read(t,raw_root,map_root,questions,wire):
    tag,dirs,forms,bodies,sides=unpack(wire);names=active(questions)
    vals={}
    if tag==b"VIunion1":
        _,view,_=ordinary(map_root,names,dirs)
        vals={k:view.lookup(k) for k in names}
    else:
        require(tag==b"VIpoint1" and len(dirs)==len(names),"wrong VIndex request set")
        for k,entry in zip(names,dirs,strict=True):
            if entry[0]==0:
                _,v,p=entry;verify_lookup(map_root,k,v,p);vals[k]=v
            else:
                require(entry[0]==1,"bad ordinary native form")
                _,view,_=ordinary(map_root,[k],entry[1]);vals[k]=view.lookup(k)
    if len(forms)==2 and forms[0]==b"VIequal1":
        names,questions=equivalent(vals,names,questions);forms=forms[1]
    require(len(forms)==len(names),"missing original value roots")
    by=defaultdict(list)
    for i,(k,l,h,last) in enumerate(questions):
        require(0<=l<=h<=t and type(last)is bool,"different original window")
        if l<h:by[k].append((i,l,h,last))
    answers=[[] for _ in questions]
    for k,form in zip(names,forms,strict=True):
        if form is None:
            require(vals[k] is None,"unproven VIndex key absence");continue
        value=vals[k];jobs=by[k]
        require(value is not None,"invented native postings")
        if form[0]==0:
            for (i,l,h,last),record in zip(jobs,form[1],strict=True):
                answers[i]=checked(value,t,l,h,last,record)
            continue
        if form[0]==1:
            ps=checked(value,t,min(v[1] for v in jobs),max(v[2] for v in jobs),False,form[1])
        else:
            require(form[0]==2,"unknown old posting opening")
            _,n,kind,tape=form
            ps=unpositions(kind,tape,0,t,n)
            tree=Directory(TreeHash,False)
            for p in ps:tree.append_leaf(leaf(p))
            require(ps and tree.root()==value,"different complete original position list")
        for i,l,h,last in jobs:
            hit=ps[bisect_left(ps,l):bisect_left(ps,h)]
            answers[i]=hit[-1:] if last else hit
    used=sorted({p for row in answers for p in row})
    require(len(used)==len(bodies) and len(sides)%32==0,"wrong original source evidence")
    if used:verify_raw_records(t,raw_root,tuple(used),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:require(not sides,"unused raw proof")
    true=dict(zip(used,bodies,strict=True))
    return [[[p,true[p]] for p in hit] for hit in answers]


def run(case):
    original_case={"go144":"go49152","sabre464":"sabre"}.get(case,case)
    loc,dates,raw_rows,raw,posts,_,pins=load(original_case)
    plan=NativePlan(loc)
    require(plan.roots==pins,"different original native value history")
    out=AREA/case
    data=json.loads((out/"report.json").read_bytes())
    answer={}
    with ExitStack() as st:
        provider=opened(st,Original(loc,True))
        db=opened(st,Archive(SIDE/(original_case+"-16"),loc,"rank-local",leaf_hashes=False,mapped=True,meter=False))
        cache=opened(st,Cache(BOUNDED/original_case/"1-mixed",plan.identity))
        source=opened(st,SourceValues(PRIOR/original_case,existing=True))
        for panel,known in data["panels"].items():
            folder=out/panel
            epoch,t,pin,qs=decode((folder/"request").read_bytes())
            source_epoch=epoch
            require(t in dates and pin==raw.at(t).root,"missing independently existing original native cutoff")
            epoch=dates.index(t)+1
            names=active(qs);map_root=pins[epoch]
            hits,used,bodies=records_for(qs,posts,raw_rows)
            expected=[[[p,raw_rows[p]] for p in row] for row in hits]
            require(sha256(encode(expected)).hexdigest()==known["original_answers_sha256"],"different target workload")
            sides=raw_sides(SimpleNamespace(n=t,root=pin,subroot=source.subroot),used,dict(zip(used,bodies,strict=True))) if used else b""
            full_map,work=prove(db,epoch,names,cache)
            unmasked,full,_=ordinary(map_root,names,full_map)
            points=[[],[],[],[]]
            for k in names:
                val,raw_path,_=provider.lookup(epoch,k)
                require(val==full.lookup(k),"ordinary and shared root disagree")
                single,_=prove(db,epoch,[k],cache)
                expanded,_,_=ordinary(map_root,[k],single)
                a,b,c=[0,val,raw_path],[1,expanded],[1,single]
                for collection,item in zip(points,(a,b,c,min((a,b,c),key=lambda v:len(compress(v)[0]))),strict=True):
                    collection.append(item)
            raw_forms=value_proofs(db,epoch,t,names,qs)
            values={k:full.lookup(k) for k in names}
            reps,collapsed=equivalent(values,names,qs)
            forms_options=[raw_forms]
            if len(reps)<len(names):
                forms_options.append([b"VIequal1",value_proofs(db,epoch,t,reps,collapsed)])
            # Decide the value proof on the joint packet and give the separate-map control
            # the same chosen bytes. The receiver groups aliases by authenticated value.
            map_options=list(dict.fromkeys([unmasked,full_map]))
            option_sizes=[min(len(compress([b"VIunion1",m,form,bodies,sides])[0]) for m in map_options)
                          for form in forms_options]
            posts_wire=forms_options[option_sizes.index(min(option_sizes))]
            items={}
            for tag,choices in [(b"VIunion1",map_options),(b"VIpoint1",points)]:
                costs=[]
                for choice in choices:
                    wire=compress([tag,choice,posts_wire,bodies,sides])[0]
                    costs.append((len(wire),wire,len(encode(choice))))
                size,wire,map_size=min(costs,key=lambda c:c[0])
                require(read(t,pin,map_root,qs,wire)==expected,"stock-root ordinary native queries changed")
                (folder/(tag.decode()+".wire")).write_bytes(wire)
                items[tag.decode()]=dict(bytes=size,map_cbor_bytes=map_size)
            answer[panel]=dict(arms=items,raw_map_root=map_root.hex(),source_epoch=source_epoch,vindex_epoch=epoch,
                               existing_native_archive=original_case,ordinary_native_work=dict(work),
                               common_vindex_value_material=len(encode(posts_wire)),original_raw_rfc_bytes=len(sides),
                               repeated_original_values=len(names)-len(reps),
                               equal_positive_values=sum(v is not None for v in values.values())-len({v for v in values.values() if v is not None}),
                               complete_value_options=option_sizes,
                               same_deduplicated_bodies=len(bodies),answer_sha256=known["original_answers_sha256"])
            print(case,panel,items,flush=True)
    (out/"vindex.json").write_text(json.dumps(answer,indent=2)+"\n")


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
