"""Fresh-process audit of every measured contact interval on the registered Go and Sabre calendars."""

from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import asdict
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from time import perf_counter
import json
import subprocess
import sys

from carry_gap_restore import split_queries
import carry_gap_contact as planner
import catchup_carry_cut as cuts
from carry_splice_reader import unpack as old_unpack
from check_carry_splice_source import assets,compress
from check_rolling_carry_catalog import OUT as ORIGINAL
from check_shared_window_genesis import config
from check_signed_native_hard import raw_sides
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import decode,encode
import flat_sorted_source as flat
from issued_catalog_splice import publish
from monotone_graph import Reader
from ordered_catalog_receipt import query_packet
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path
import rolling_carry_catalog as roll
from shared_window_genesis import record_tape
import snapshot_hash_archive as snapshots
import compact_snapshot_hash
from vindex_external_audit import SourceValues


AREA=Path("tmp/carry-gap-recovery-2026-11-25").resolve()
CODE=Path(__file__).with_name("carry_gap_restore.py").resolve()
FLAT=Path("tmp/flat-sorted-source-2026-11-22").resolve()


@lru_cache(maxsize=16)
def compressed_seal(data):
    return compress(data)[0]


def transport(obj):
    choices=[compress(obj)[0]]
    if type(obj[1]) is bytes:
        cert=compressed_seal(obj[1])
        body=compress([obj[0],*obj[2:]])[0]
        choices.append(b"CGZ1"+len(cert).to_bytes(4,"big")+cert+body)
    return min(choices,key=len)


def fresh(cfg,request,wire,deny=False,*,deliver=False):
    with TemporaryDirectory() as temp:
        p=Path(temp);(p/"trust").write_bytes(encode(cfg));(p/"ask").write_bytes(encode(request))
        start=perf_counter()
        run=subprocess.run([sys.executable,CODE,"trust","ask",*(["--deliver"] if deliver else [])],
                           cwd=temp,input=wire,capture_output=True)
        elapsed=perf_counter()-start
    if deny:
        require(run.returncode!=0,"accepted tampered recovery evidence")
        return None
    if run.returncode:
        raise ValueError(run.stderr.decode(errors="replace")[-2000:])
    return decode(run.stdout),elapsed


class Case:
    def __init__(self,case):
        self.case=case
        name,folder,cfg,names,dates,_,_,_,pins,_,_=assets(case)
        self.out=AREA/name;self.out.mkdir(exist_ok=True,parents=True)
        self.name=name;self.dates=[0,*dates];self.ps=names;self.pins=pins
        self.trust=Trust(*cfg[0])
        _,_,_,wasm,driver,_=config(case)
        db=build_case(case,dates[-1])
        image=(FLAT/"approved/flat_sorted_source.id").read_text().strip()
        self.cfg=[*cfg,str(wasm.resolve()),str(driver.resolve()),image,db.images["ordinary"],dates]
        self.raw=SourceValues(folder,existing=True)
        self.rows=[self.raw.rows(p) for p in range(dates[-1])]
        self.units={p:self.raw.subroot(p,1) for ps in names.values() for p in ps}
        self.steps=[];self.states=[roll.genesis()];self.holds=[];self.heads=[[]];self.frames=[]
        self.clock=Directory(TreeHash,True)
        token=roll.state_digest(roll.context(self.trust),self.states[0]);self.holds.append(token)
        for i,n in enumerate(dates,1):
            packet=old_unpack((ORIGINAL/name/(str(i)+".delta")).read_bytes())
            tag,state,receipt,t,columns,words,opaque,cut,link=packet
            require(state==self.states[-1] and t==n and tag==b"CATdelta1","changed immediate control")
            held,current,entry,_=roll.update(self.trust,cfg[1],cfg[2],token,packet)
            require(entry==roll.framed_entry(roll.context(self.trust),*pins[i-1]),"unrelated actual historical root")
            m,leaves,_,_=roll.group_delta(self.trust.policy,self.dates[i-1],t,columns,words,opaque)
            roots,proof,_=publish(self.heads[-1],leaves)
            require(proof==cut and [v.head.digest for v in roots]==pins[i-1][3],"different archived transition")
            self.frames.append(leaves);self.heads.append(roots);self.holds.append(held)
            self.states.append(current);self.steps.append(packet);self.clock.append_leaf(TreeHash.leaf(entry));token=held
        self.history=snapshots.Archive(stride=2,top_level=3)
        self.material=flat.Material(db,self.history)
        self.providers=[]
        for folder in sorted((p for p in [FLAT/case,FLAT/(case+"256"),FLAT/name] if (p/"receipt").exists())):
            receipt=(folder/"receipt").read_bytes()
            a=flat.Anchor.parse(verified_journal(cfg[1],image,folder/"receipt"))
            n=a.last.epoch
            require(a.last==self.material.cuts[n],"different real B+ cutoff")
            r=Reader((folder/"input").read_bytes())
            require(r.take(8)==b"BHinput1" and r.take(32)==self.trust.policy,"wrong registered B+ program")
            authorities={}
            for _ in range(r.number(1)):
                ident=r.take(32)
                authorities[ident.hex()]=r.take(r.number(4))
            prev=authorities[db.images["ordinary"]]
            tree=Directory(TreeHash,True)
            for cut in self.material.cuts[1:n+1]: tree.append_leaf(cut.leaf())
            require(tree.root()==a.catalogue,"unrelated external B+ history")
            self.providers.append((n,receipt,prev,tree))
        self.providers.sort(key=lambda x:x[0])
        self.questions=[[]]
        for i,t in enumerate(dates,1):
            keys=sorted((bisect_left(ps,t),k) for k,ps in names.items() if ps[0]<t)
            freq,key=keys[-1];rare=keys[0][1]
            q=[[i,t,pins[i-1][1],k,low,hi,last] for k,low,hi,last in
               [(key,max(0,t-8),t,False),(key,0,t,True),(rare,0,t,False),
                (b"!!unseen-registered-gap!!",0,t,False)]]
            self.questions.append(q)

    def outputs(self,qs):
        selected=[]
        for _,_,_,k,lo,hi,last in qs:
            ps=self.ps.get(k,())
            hit=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
            selected.append(hit[-1:] if last else hit)
        return selected

    def answer_digest(self,qs):
        return [[len(ps),sha256(encode([[p,self.rows[p]] for p in ps])).digest()] for ps in self.outputs(qs)]

    def flat_for(self,j):
        p=next(s for s in self.providers if s[0]>=j)
        horizon,receipt,prior,tree=p
        link=self.steps[horizon-1][-1]
        opening=[self.material.cuts[j].wire(),list(inclusion_path(tree.at(horizon),j-1))]
        return horizon,receipt,[b"FLAT",prior,opening],link,p

    def columns(self,a,b,qs,tag=b"CGbulk01",flat_provider=False):
        first=0 if tag==b"CGgen001" else a
        base=self.dates[first];end=self.dates[b]
        names={k:ps[bisect_left(ps,base):bisect_left(ps,end)] for k,ps in self.ps.items()}
        specs,plan=split_queries(qs,base,names)
        old=self.heads[first]
        each=[query_packet(old,k,lo,hi,latest=last) for k,lo,hi,last in specs]
        bounds={}
        for k,lo,hi,_ in specs:
            left,right=bounds.get(k,(lo,hi));bounds[k]=(min(left,lo),max(right,hi))
        bands=[query_packet(old,k,lo,hi) for k,(lo,hi) in bounds.items()]
        selected=sorted({p for ps in self.outputs(qs) for p in ps})
        used=set(selected)
        body=[self.rows[p] for p in selected]
        fields=[]
        for i in range(first,b):
            _,_,_,_,cols,words,opaque,_,_=self.steps[i]
            ps=sorted({v.head.lo[1] for v in self.frames[i]})
            fields.append([self.dates[i+1],cols,b"".join(self.units[p] for p in ps if p not in used),opaque])
        cut,actual=cuts.prove(old,self.frames[first:b])
        require([[v.head.digest for v in roots] for roots in actual]==[row[3] for row in self.pins[first:b]],
                "joint prior cut has a different genuine endpoint")
        old_cuts=[p[7] for p in self.steps[first:b]]
        strict=raw_sides(SimpleNamespace(n=end,root=self.pins[b-1][1],subroot=self.raw.subroot),
                         selected,{p:self.rows[p] for p in selected}) if selected else b""
        raw_path=[strict[i:i+32] for i in range(0,len(strict),32)]
        previous=[[self.pins[i-1],list(inclusion_path(self.clock.at(first),i-1))] for i in sorted({q[0] for q in qs if q[0]<first})]
        cert,profile,link=self.steps[b-1][2],b"CARRY",self.steps[b-1][-1]
        if flat_provider: _,cert,profile,link,_=self.flat_for(b)
        common=[tag,cert,profile,link,self.states[first],fields,old_cuts if tag==b"CGeach01" else cut]
        options=[[ *common,mode,opened,body,raw_path,previous] for mode,opened in ((b"each",each),(b"bands",bands))]
        if each==bands: options=options[:1]
        wire,packet=min(((transport(o),o) for o in options),key=lambda x:len(x[0]))
        return wire,packet,dict(one_origin_cut=len(cut),separate_cuts=sum(map(len,old_cuts)),
                                mapped_word_replacements=sum(base<=p<end for p in used),native_raw_side_words=len(raw_path))

    def raw_packet(self,b,enrolled):
        t=self.dates[b]
        cert=self.steps[b-1][2] if enrolled else None
        profile=b"CARRY" if enrolled else None
        opts=[[b"CGraw001",cert,profile,self.steps[b-1][-1],self.dates[1:b+1],f,record_tape(self.rows[:t],f)] for f in range(3)]
        return min((transport(v) for v in opts),key=len)

    def bplus(self,b,qs):
        horizon,receipt,profile,link,p=self.flat_for(b)
        tree=p[3]
        grouped=defaultdict(list)
        for e,_,_,k,lo,hi,last in qs: grouped[e].append((route(k),lo,hi,last))
        witnesses=[]
        for e,specs in grouped.items():
            snapshot=self.history.snapshot(e)
            plain=snapshot.prove(specs,self.rows)
            compact=compact_snapshot_hash.compact(snapshot.head,specs,plain)
            available=min((plain,compact),key=lambda v:len(compress(v)[0]))
            witnesses.append([[self.material.cuts[e].wire(),list(inclusion_path(tree.at(horizon),e-1))],available])
        packet=[b"CGquery1",receipt,link,profile[1],witnesses]
        return transport(packet)


def process_case(case):
    d=Case(case)
    n=len(d.steps)
    prices={};details=[];examples={}
    try:
        replay_cache={}
        for b in range(1,n+1):
            replay_cache[b]={mode:d.raw_packet(b,bool(mode)) for mode in (0,1)}
            for a in range(b):
                span=d.out/f"{a}-{b}";span.mkdir(exist_ok=True)
                qs=sum(d.questions[a+1:b+1],[])
                req=[d.holds[a],[a,b,d.dates[b]],qs];gold=d.answer_digest(qs)
                (span/"request").write_bytes(encode(req))
                scope=dict(start=a,end=b,raw_start=d.dates[a],raw_end=d.dates[b],questions=len(qs),
                           query_bytes=len(encode(req)),answers_sha256=sha256(encode(gold)).hexdigest(),arms={})
                target= [d.holds[b],d.states[b],d.pins[a:b],gold]
                for mode in ("bulk","separate","old_carry","raw_only","raw_registered","bplus_recovery","bplus_query"):
                    metadata={}
                    if mode in ("bulk","separate","old_carry","bplus_recovery"):
                        tag={"separate":b"CGeach01","old_carry":b"CGgen001"}.get(mode,b"CGbulk01")
                        wire,obj,metadata=d.columns(a,b,qs,tag,mode=="bplus_recovery")
                        if mode=="bulk" and (a,b)==(1,n): examples["bulk"]=(req,obj)
                    elif mode=="bplus_query": wire=d.bplus(b,qs)
                    else: wire=replay_cache[b][mode=="raw_registered"]
                    (span/(mode+".wire")).write_bytes(wire)
                    result,cpu=fresh(d.cfg,req,wire)
                    if mode=="bplus_query":
                        require(result[0]==gold,"incorrect independent B+ answers")
                    else:
                        require(result[:4]==target,"different restored clocks, outputs, original raw heads or application roots")
                        metadata.update(result[4])
                    scope["arms"][mode]=dict(bytes=len(wire),wall_s=cpu,sha256=sha256(wire).hexdigest(),**metadata)
                horizon=d.flat_for(b)[0]
                scope["bplus_certified_horizon"]=horizon
                scope["bplus_usable_at_contact"]=horizon==b
                no_asks=[d.holds[a],[a,b,d.dates[b]],[]]
                bare=obj=None
                bare,_,met=d.columns(a,b,[])
                result,t=fresh(d.cfg,no_asks,bare)
                require(result[:3]==target[:3] and result[3]==[],"incomplete source-only catch-up")
                (span/"source-only.wire").write_bytes(bare)
                scope["source_only"]=dict(bytes=len(bare),**met)
                (span/"verified.json").write_text(json.dumps(scope,indent=2)+"\n")
                details.append(scope)
                prices[a,b]={m:v["bytes"] for m,v in scope["arms"].items()
                             if m not in ("raw_only","bplus_query") and (m!="bplus_recovery" or horizon==b)}
            print(d.name,"end",b,"of",n,flush=True)
        plans={}
        for name,avail,lags in [("immediate",range(1,n+1),[0]*n),("delay1",range(1,n+1),[1]*n),
                                  ("delay2",range(1,n+1),[2]*n),("at_end",[n],[n]*n),
                                  ("even_contacts",sorted({*range(2,n+1,2),n}),[2]*n),
                                  ("unavailable_immediate",sorted({*range(2,n+1,2),n}),[0]*n)]:
            left=planner.earliest_left(list(range(n+1)),[min(n,i+lag) for i,lag in enumerate(lags,1)])
            ans=planner.measured(prices,left,avail)
            plans[name]=asdict(ans) if ans else None
        negative=reject(d,examples["bulk"])
        report=dict(case=d.name,dates=d.dates,intervals=len(details),panels=details,plans=plans,
                    prior_state_bytes=32,rejections=negative,
                    sum_actual_independent_endpoint_receipt_bytes=sum(len(s[2]) for s in d.steps),
                    endpoint_receipt_bytes=[len(s[2]) for s in d.steps],
                    immediate_source_only_legacy=sum((ORIGINAL/d.name/(str(i)+".delta")).stat().st_size for i in range(1,n+1)),
                    all_prior_raw_body_bytes=sum(map(len,d.rows)),source_truth="actual enrolled CARRY + external signed raw",
                    query_only_does_not_restore_catalogues=True)
        (d.out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
        print(d.name,json.dumps(plans),flush=True)
    finally: d.raw.close()


def reject(d,example):
    from copy import deepcopy
    req,packet=example
    labels=[]
    def altered(v):
        require(v,"empty negative fixture")
        return bytes([v[0]^1])+v[1:]
    for label in ("held","calendar","interior_order","origin_cut","mapped","receipt","signature","raw_body","interior_pin"):
        r,p=deepcopy(req),deepcopy(packet)
        if label=="held": r[0]=altered(r[0])
        elif label=="calendar": r[1][1]-=1
        elif label=="interior_order": p[5][0],p[5][1]=p[5][1],p[5][0]
        elif label=="origin_cut": p[6]=p[6]+b"\x00"
        elif label=="mapped":
            idx=next(i for i,v in enumerate(p[5]) if v[2]);p[5][idx][2]=altered(p[5][idx][2])
        elif label=="receipt": p[1]=altered(p[1])
        elif label=="signature":
            if isinstance(p[3][0],dict): p[3][0]["tree_head_signature"]=p[3][0]["tree_head_signature"][:-8]
            else: p[3][0]=p[3][0][:-8]
        elif label=="raw_body": p[9][0]=p[9][0]+b"x"
        elif label=="interior_pin": r[2][0][2]=altered(r[2][0][2])
        fresh(d.cfg,r,transport(p),deny=True);labels.append(label)
    return labels


if __name__=="__main__":
    for case in sys.argv[1:]: process_case(case)
