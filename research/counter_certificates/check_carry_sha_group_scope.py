"""Cross-check actual earlier issuances, multi-key sharing, and rejection at genuine certified roots."""

from collections import defaultdict
from copy import copy,deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from check_carry_sha_group_service import Data,AREA,FREQUENCY,check,formats,freeze
from check_carry_splice_source import compress
from check_ordered_catalog_crossover import raw_packet
from external_prefix_caps import decode,encode
from mapper_directory_service import original_frames
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
import compact_snapshot_hash
from ct_balance_log import route


def external(cfg,qs,wire,wanted):
    with TemporaryDirectory() as temp:
        f=Path(temp)/"public";f.write_bytes(encode([cfg,qs]))
        code=Path(__file__).with_name("carry_sha_group_controls.py").resolve()
        r=subprocess.run([sys.executable,code,f],cwd=temp,input=wire,capture_output=True)
    require(r.returncode==0,r.stderr.decode(errors="replace")[-1000:])
    require(decode(r.stdout)==wanted,"different native control answers")


def all_versions(cfg,qs,objects,wanted,folder,label):
    metrics={}
    for obj in objects:
        for kind,(wire,codec) in formats(obj).items():
            if kind not in metrics or len(wire)<len(metrics[kind][0]):
                metrics[kind]=(wire,codec)
    out={}
    for kind,(wire,codec) in metrics.items():
        external(cfg,qs,wire,wanted)
        (folder/(label+"-"+kind+".wire")).write_bytes(wire)
        out[kind]=dict(bytes=len(wire),codec=codec,sha256=sha256(wire).hexdigest())
    return out


def fq_union(s,qs,parent,link):
    from bench_incidence_directory import OUT
    from incidence_storage import Reader
    from multikey_incidence_directory import bank_write
    from vindex_cold_public import encode_increasing
    source=OUT/s.data.name
    descriptor=json.loads((source/"cache.json").read_bytes())["frequency"]["8"]
    db=Reader(s.data.name,source/"frequency-8.rows",bytes.fromhex(descriptor["identity"]))
    groups=defaultdict(list)
    for e,t,pin,k,l,h,last in qs:groups[e].append((k,l,h,last))
    used=sorted({p for v in s.data.outputs(qs) for p in v})
    ids={p:i for i,p in enumerate(used)}
    openings=[]
    try:
        for e,jobs in groups.items():
            snap=db.snapshot(e);proof,_,selected,_=bank_write(db,snap,s.data.dates[e],jobs)
            selected_ids=[ids[p] for p in selected]
            choice=None if selected_ids==list(range(len(used))) else encode_increasing(selected_ids)
            openings.append([proof,choice])
    finally:db.close()
    return [b"FQunion1",parent,link,openings,[s.data.rows[p] for p in used]]


def controls(s,qs,upto,cfg,folder,wanted):
    d=s.data;e=max(q[0] for q in qs);raw=raw_packet(s.fixture,max(q[1] for q in qs))
    external(cfg,qs,raw,wanted);(folder/"raw.wire").write_bytes(raw)
    result={"raw":{"whole":{"bytes":len(raw)}}}
    prefix=copy(s.db)
    prefix.views={k:v[:upto+1] for k,v in s.db.views.items()}
    prefix.raw=s.db.raw[:d.dates[upto]];prefix.labels=s.db.labels[:d.dates[upto]]
    material,_=original_frames(prefix,[[q[1],q[2],q[3],q[4],q[5],q[6]] for q in qs])
    result["carry"]=all_versions(cfg,qs,[[b"OCcarry1",d.steps[upto-1][2],s.links[upto],material]],
                                 wanted,folder,"carry")
    h,cert,kind,_,source=d.flat_for(upto)
    grouped=defaultdict(list)
    for ep,_,_,k,l,high,last in qs:grouped[ep].append((route(k),l,high,last))
    witnesses=[]
    from rfc_catalog_query import inclusion_path
    for i,requests in grouped.items():
        cut=[d.material.cuts[i].wire(),list(inclusion_path(source[3].at(h),i-1))]
        snap=d.history.snapshot(i)
        standard=snap.prove(requests,d.rows)
        compact=compact_snapshot_hash.compact(snap.head,requests,standard)
        witnesses.append([cut,min((standard,compact),key=lambda v:len(compress(v)[0]))])
    obj=([b"OCBplus1",cert,s.links[h],kind[1],*witnesses[0]] if len(qs)==1 else
         [b"GSBmulti",cert,s.links[h],kind[1],witnesses])
    result["B+"]=all_versions(cfg,qs,[obj],wanted,folder,"bplus")
    if d.case=="sabre" and len(qs)>1:
        openings=[];parent=link=None
        for q in qs:
            tag=next(label for label,old in s.questions if old==q)
            src=(FREQUENCY/d.name/"crossover"/tag/"whole.wire").read_bytes()
            _,rec,sig,rows=unpack(src)
            require((parent is None or parent==rec) and (link is None or link==sig),"multiple FQ authorities")
            parent,link=rec,sig;openings.extend(rows)
        by={};bodies=[];reduced=[]
        for proof,records,path in openings:
            ids=[]
            for record in records:
                if record not in by:by[record]=len(bodies);bodies.append(record)
                ids.append(by[record])
            reduced.append([proof,ids,path])
        result["FQ"]=all_versions(cfg,qs,[[b"FQcold02",parent,link,openings],
                                           [b"FQshare1",parent,link,reduced,bodies],fq_union(s,qs,parent,link)],
                                   wanted,folder,"fq")
    elif d.case=="sabre" and len(qs)==1:
        label=next((k for k,v in s.questions if v==qs[0]),None)
        if label:
            result["FQ"]={}
            for edition in ("whole","separate"):
                wire=(FREQUENCY/d.name/"crossover"/label/(edition+".wire")).read_bytes()
                external(cfg,qs,wire,wanted)
                result["FQ"][edition]={"bytes":len(wire)}
    return result


def source_profiles(s,qs,upto,folder,wanted):
    job=s.job(qs,upto);res={};chosen={}
    for role,allow in (("full_IV",False),("allowed_suffix",True)):
        options,tested=s.choose(job,allow);wins={}
        for _,obj,mask,conv in options:
            for kind,(wire,codec) in formats(obj).items():
                if kind not in wins or len(wire)<len(wins[kind][0]):wins[kind]=(wire,codec)
        res[role]={"metadata_candidates":tested}
        for kind,(wire,codec) in wins.items():
            stats=check(s.cfg,qs,wire,allow,wanted)
            (folder/(role+"-"+kind+".wire")).write_bytes(wire)
            res[role][kind]=dict(bytes=len(wire),verified=stats,codec=codec,wire_sha256=sha256(wire).hexdigest())
        chosen[role]=min((v[0] for v in wins.values()),key=len)
    return res,chosen


def reject(s):
    d=s.data;n=len(d.steps)
    q=next(q for k,q in s.questions if k==("hot-all" if d.case=="go" else "historical-single"))
    label=next(k for k,x in s.questions if x==q)
    wire=(s.out/label/"allowed_suffix-whole.wire").read_bytes()
    obj=unpack(wire);changes=[]
    def damage(v):return bytes([v[0]^1])+v[1:]
    for name in ("wrong_CARRY","wrong_raw_pin","early_raw_context","wrong_return","wrong_signature",
                 "arbitrary_CV","incorrect_length","omitted_needed_true_catalogue","unapproved_compression"):
        part=deepcopy(obj);qs=[deepcopy(q)];enabled=True
        at=next(i for i,r in enumerate(part[6]) if isinstance(r[2],list) and r[2][0])
        if name=="wrong_CARRY":part[1]=damage(part[1])
        elif name=="wrong_raw_pin":qs[0][2]=damage(qs[0][2])
        elif name=="early_raw_context":part[-1]=damage(part[-1])
        elif name=="wrong_return":part[4][0]+=b"!"
        elif name=="wrong_signature":part[2][1]=damage(part[2][1])
        elif name=="arbitrary_CV":part[6][at][2][1]=damage(part[6][at][2][1])
        elif name=="incorrect_length":part[6][at][2][0]+=1
        elif name=="omitted_needed_true_catalogue":
            part[6][at][2]=s.tapes[at].root;part[6][at][3]=[]
        else:enabled=False
        check(s.cfg,qs,compress(part)[0],enabled)
        changes.append(name)
    q=[n,d.dates[-1],d.pins[-1][1],b"~z~never-registered~",0,d.dates[-1],False]
    job=s.job([q],n)
    mask=tuple(len(available)-1 if available else 0 for _,available,_ in job.frames)
    obj=s.compile(job,mask,"names")
    from shared_window_genesis_head import read_digest
    signed,_=read_digest(d.trust.origin,d.dates[n],d.pins[-1][1],s.links[n],d.cfg[2])
    reports=check(s.cfg,[q],compress(obj)[0],True,[signed,[[]]])
    at=next(i for i,r in enumerate(obj[6]) if isinstance(r[2],list) and r[2][0] and r[2][4] is not None)
    # The authentic row bytes, its real SHA and raw/chain targets stay exactly the same.
    # An unrelated literal name cannot establish lexical exclusion of hidden earlier rows.
    obj[5].append([1,b"!!not-the-preimage-of-an-opened-route!!"])
    obj[6][at][2][4]=len(obj[5])
    check(s.cfg,[q],compress(obj)[0],True)
    return [*changes,"unbound_literal_guard_on_an_unchanged_real_native_tape"],reports


def run(case):
    s=Data(case);d=s.data;n=len(d.steps)
    try:
        cfg=[*s.cfg,*d.cfg[3:7],(FREQUENCY/"approved/frequency_bank_source.id").read_text().strip() if case=="sabre" else None]
        total=0
        for label,q in s.questions:
            folder=s.out/label;job=s.job([q],n)
            from shared_window_genesis_head import read_digest
            signed,_=read_digest(d.trust.origin,d.dates[n],d.pins[-1][1],s.links[n],d.cfg[2])
            wanted=[signed,job.truth]
            for file in (folder/"raw.wire",*folder.glob("carry-*.wire"),*folder.glob("bplus-*.wire")):
                external(cfg,[q],file.read_bytes(),wanted);total+=1
            if case=="sabre":
                for how in ("whole","separate"):
                    external(cfg,[q],(FREQUENCY/d.name/"crossover"/label/(how+".wire")).read_bytes(),wanted);total+=1
            for role in ("full_IV","allowed_suffix"):
                for how in ("whole","separate"):
                    check(s.cfg,[q],(folder/(role+"-"+how+".wire")).read_bytes(),role=="allowed_suffix",wanted);total+=1
        tests={}
        for name,qs,upto in [("earlier_historical",[s.questions[0][1]],s.questions[0][1][0]),
                             ("all_five",[q for _,q in s.questions],n),
                             ("two_recent",[q for label,q in s.questions if label in ("late-short-window","latest-real-raw")],n)]:
            folder=s.out/name;folder.mkdir(exist_ok=True)
            freeze(folder/"queries",encode(qs))
            job=s.job(qs,upto)
            signed,_=read_digest(d.trust.origin,d.dates[upto],d.pins[upto-1][1],s.links[upto],d.cfg[2])
            wanted=[signed,job.truth]
            sources,_=source_profiles(s,qs,upto,folder,wanted)
            comparators=controls(s,qs,upto,cfg,folder,wanted)
            tests[name]=dict(epochs=upto,size=d.dates[upto],true_original_parent_sha256=sha256(d.steps[upto-1][2]).hexdigest(),
                             profiles=sources,controls=comparators,unique_returned=len(job.bodies),
                             total_returns=sum(map(len,job.truth)),answers_sha256=sha256(encode(wanted)).hexdigest())
            (folder/"report.json").write_text(json.dumps(tests[name],indent=2)+"\n")
            print(d.name,name,[min(sources[r][how]["bytes"] for how in ("whole","separate")) for r in sources],
                  {k:min(x["bytes"] for x in v.values()) for k,v in comparators.items()},flush=True)
        refused,after=reject(s)
        out=dict(case=d.name,rechecked_original_five_packets=total,additional=tests,rejected=refused,
                 genuine_after_all_names_stats=after,source_group_counts=[len(t.names) for t in s.tapes],
                 total_group_bytes=sum(len(t.bytes) for t in s.tapes),
                 total_possible_boundary_cache_words=sum(len({offset//64 for offset in t.starts[:-1] if offset>=64}) for t in s.tapes),
                 complete_prefix_block_state_words_in_diagnostic=sum(len(t.states)-1 for t in s.tapes))
        (s.out/"scope.json").write_text(json.dumps(out,indent=2)+"\n")
        print(d.name,"refused",len(refused),flush=True)
    finally:d.raw.close()


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
