"""Price registered CARRY-only full and SHA-suffix reads against identical original historical questions."""

from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache
from hashlib import sha256
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import subprocess
import sys

from carry_sha_group_cut import Tape
from carry_sha_group_service import Known,deterministic,raw_tiles,partial_group
from check_carry_gap_restore import Case
from check_carry_splice_source import compress
from check_ordered_catalog_crossover import panels,raw_packet
from ct_balance_log import route
from external_prefix_caps import decode,encode
from mapper_directory_service import original_frames
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import unpack,cold
from original_extension_indexes import build_case
from packed_digit_runs import require
import raw_sha_opening as sha
import rolling_carry_catalog as roll
from shared_window_genesis_head import prove as origin
from catalog_returned_runs import positions
import compact_snapshot_hash


AREA=Path("tmp/original-carry-group-sha-2026-11-25").resolve()
CODE=Path(__file__).with_name("carry_sha_group_service.py").resolve()
REPO=Path(__file__).resolve().parents[2]
FREQUENCY=REPO/"tmp/frequency-bank-source-2026-11-25"
PREVIOUS=REPO/"tmp/carry-cut-splice-2026-11-25/sabre464/crossover"


@lru_cache(None)
def sealed(data):return best_transport(data)


def formats(obj):
    cert,sc=sealed(obj[1])
    whole,wc=best_transport(obj)
    tail,tc=best_transport([obj[0],*obj[2:]])
    framing=b"OZs1"+len(cert).to_bytes(4,"big")+cert+tail
    return {"whole":(whole,wc),"separate":(framing,sc+"+"+tc)}


def freeze(path,body):
    if path.exists():require(path.read_bytes()==body,"previously frozen source or question changed")
    else:path.write_bytes(body)


def check(cfg,qs,packet,approved,gold=None):
    with TemporaryDirectory() as temp:
        p=Path(temp)/"public"
        p.write_bytes(encode([cfg,qs,approved]))
        r=subprocess.run([sys.executable,CODE,p],input=packet,cwd=temp,capture_output=True)
    if gold is None:
        require(r.returncode!=0,"accepted a changed partial original source")
        return
    require(r.returncode==0,r.stderr.decode(errors="replace")[-1500:])
    result=decode(r.stdout)
    require(result[:2]==gold,"wrong original qualified raw answers")
    return result[2]


def external(case,q,wire,*,fq=False):
    if fq:
        import frequency_bank_source
        value=frequency_bank_source.receive(case,[q],encode(unpack(wire)))
        return [value[0],value[1][0]]
    return cold(case,q,wire)


class Data:
    def __init__(self,case):
        self.case=case;self.data=Case(case)
        d=self.data;self.n=d.dates[-1];self.out=AREA/d.name
        self.out.mkdir(exist_ok=True,parents=True)
        self.db=build_case(case,self.n)
        self.cfg=[*d.cfg[:3],str(sha.LIB.resolve())]
        self.tapes=[];self.groups=[]
        for i,actual in enumerate(d.steps):
            t=actual[3];base=d.dates[i];cols=actual[4]
            m,_,_,_=roll.group_delta(d.trust.policy,base,t,cols,actual[5],actual[6])
            names=[k for k,_ in cols];tape=Tape(base,t,list(m.rows),names)
            require(tape.root==m.statement()[92:],"different genuine CPGRPS01 words")
            self.tapes.append(tape)
            self.groups.append({k:(ref,d.ps[k][bisect_left(d.ps[k],base):bisect_left(d.ps[k],t)])
                                for k,(_,ref) in zip(names,m.rows,strict=True)})
        fixture=SimpleNamespace(dates=d.dates[1:],labels=self.db.labels,tree=self.db.tree,
                                trust=d.trust,signed=d.steps[-1][-1],notes=d.cfg[2],raw=d.rows,
                                evidence_tree=self.db.tree)
        self.fixture=fixture
        self.questions=[]
        for label,q,truth in panels(fixture):
            if case=="sabre":require(encode(q)==(PREVIOUS/label/"query").read_bytes(),"not previously frozen Sabre request")
            folder=self.out/label;folder.mkdir(exist_ok=True)
            freeze(folder/"query",encode(q))
            self.questions.append((label,q))
        freeze(self.out/"cohorts",encode(self.questions))
        self.links={}
        for i in range(1,len(d.steps)+1):
            self.links[i]=origin(d.trust.origin,d.steps[i-1][-1],self.db.tree,d.dates[i],d.cfg[2],digest_only=True)

    def job(self,qs,upto):
        d=self.data
        result=d.outputs(qs);ret=sorted({p for v in result for p in v});bodies=[d.rows[p] for p in ret]
        claims=[]
        for q,v in zip(qs,result,strict=True):
            mode,tape=positions(v,q[4],q[5]);claims.append([mode,len(v),tape])
        raw,tiles,pins,witness=raw_tiles(d.dates[1:upto+1],ret,bodies,native=d.raw.subroot)
        require(pins==[v[1] for v in d.pins[:upto]],"not the full genuine raw prefix")
        hint=defaultdict(list)
        for q,v in zip(qs,result,strict=True):hint[route(q[3])].append(v)
        known=Known(raw,hint)
        all_keys=sorted({q[3] for q in qs});frames=[]
        for i,tape in enumerate(self.tapes[:upto]):
            jobs=defaultdict(list);base=d.dates[i];end=d.dates[i+1]
            for (_,_,_,k,l,h,last),ps in zip(qs,result,strict=True):
                lo,hi=max(base,l),min(end,h)
                if lo<hi and not(last and ps and ps[-1]>=end):jobs[k].append((lo,hi,last))
            if not jobs or not tape.names:
                frames.append(([],None,None));continue
            keys=sorted(jobs);supp=[]
            for k in keys:
                ref,ps=self.groups[i].get(k,(None,()))
                if all(deterministic(ref,*q) is not None for q in jobs[k]):supp.append(None)
                else:
                    m,enc=positions(ps,ref.first,ref.last+1)
                    remaining=b"".join(d.units[p] for p in ps if p not in raw)
                    from nested_postings import Group,Node
                    group=Group()
                    for p in ps:group.append(Node.single(p,d.units[p]))
                    tree=group.root()
                    require(tree.ref==ref,"unrelated original group subtree")
                    _,branches=partial_group(ref,jobs[k],route(k),base,end,known,node=tree)
                    whole=[m,len(ps),enc,remaining]
                    supp.append(min((whole,[b"NPcut001",branches]),key=lambda v:len(compress(v)[0])))
            choices=[tape.choice(keys,suffix=False),tape.choice(keys,suffix=True)]
            if choices[0]==choices[1]:choices=choices[:1]
            frames.append((keys,choices,supp))
        truth=[[[p,d.rows[p]] for p in v] for v in result]
        return SimpleNamespace(upto=upto,qs=qs,known=known,public_keys=all_keys,frames=frames,claims=claims,
                               bodies=bodies,sides=witness,truth=truth)

    def compile(self,job,mask,encoding):
        d=self.data
        info=[];forced=set(job.public_keys);seen={}
        for i,((keys,options,supp),option) in enumerate(zip(job.frames,mask,strict=True)):
            if not options:info.append(None);continue
            block,cv,partial,start,guard,confirmed=options[option]
            if guard is not None:forced.add(guard)
            tape=self.tapes[i]
            for k in tape.names[start:]:seen.setdefault(k,len(seen))
            info.append((block,cv,partial,start,guard))
        keys=list(job.public_keys);extras=[]
        for name in seen:
            if name in job.public_keys:continue
            if name in forced or encoding=="names" or encoding=="short" and len(name)<32:
                extras.append([1,name])
            else:extras.append([0,route(name).to_bytes(32,"big")])
            keys.append(name)
        ids={k:i for i,k in enumerate(keys)}
        fields=[]
        for i,(spec,(used,options,supp)) in enumerate(zip(info,job.frames,strict=True)):
            tape=self.tapes[i]
            if spec is None:
                item=tape.root if tape.names else b""
                fields.append([tape.end-tape.base,len(tape.names),item,[]]);continue
            block,cv,partial,start,guard=spec
            words=[[ids[name],job.known.encode(key,ref,tape.base)]
                   for name,(key,ref) in zip(tape.names[start:],tape.entries[start:],strict=True)]
            item=[block,cv,partial,words,ids[guard] if guard is not None else None]
            fields.append([tape.end-tape.base,len(tape.names),item,supp])
        return [b"CGSha001",d.steps[job.upto-1][2],self.links[job.upto],job.claims,job.bodies,extras,fields,job.sides]

    def choose(self,job,advanced):
        menu=[list(range(len(options))) if advanced and options else [0] for _,options,_ in job.frames]
        # Screen only suffix metadata (no return ledger or repeated uncompressible stock seal).
        # Whole/XZ/Brotli and split receipt are measured on the two best distinct metadata candidates.
        shortlist={}
        for mask in product(*menu):
            for convention in ("hash","short","names"):
                obj=self.compile(job,mask,convention)
                key=sha256(encode(obj[5:7])).digest()
                if key not in shortlist:
                    size=len(compress(obj[5:7])[0])
                    shortlist[key]=(size,obj,mask,convention)
        return sorted(shortlist.values(),key=lambda x:x[0])[:2],len(shortlist)

    def controls(self,label,q,folder,gold):
        d=self.data
        if self.case=="sabre":
            old_dir=REPO/"tmp/ordered-catalog-source-2026-11-25/sabre464/crossover"/label
            originals={k:unpack((old_dir/(k+".wire")).read_bytes()) for k in ("carry","bplus")}
            literal=(old_dir/"raw.wire").read_bytes()
        else:
            literal=raw_packet(self.fixture,q[1])
            m,_=original_frames(self.db,[[q[1],q[2],q[3],q[4],q[5],q[6]]])
            originals={"carry":[b"OCcarry1",d.steps[-1][2],self.links[len(d.steps)],m]}
            snap=d.history.snapshot(q[0]);ask=[(route(q[3]),q[4],q[5],q[6])]
            plain=snap.prove(ask,d.rows)
            flat=d.flat_for(len(d.steps))
            obj=[b"OCBplus1",flat[1],self.links[len(d.steps)],flat[2][1],d.material.opening(q[0])]
            forms=[[*obj,plain],[*obj,compact_snapshot_hash.compact(snap.head,ask,plain)]]
            originals["bplus"]=min(forms,key=lambda v:len(compress(v[3:])[0]))
        require(external(self.case,q,literal)==gold,"not the same original raw replay")
        (folder/"raw.wire").write_bytes(literal)
        results={"raw":{"whole":len(literal)}}
        for kind,obj in originals.items():
            results[kind]={}
            for edition,(wire,_) in formats(obj).items():
                require(external(self.case,q,wire)==gold,"not the same issued old control")
                (folder/(kind+"-"+edition+".wire")).write_bytes(wire)
                results[kind][edition]=len(wire)
        fq=FREQUENCY/d.name/"crossover"/label
        if (fq/"whole.wire").exists():
            results["FQ"]={}
            for edition in ("whole","separate"):
                wire=(fq/(edition+".wire")).read_bytes()
                require(external(self.case,q,wire,fq=True)==gold,"unrelated FQ signed query")
                results["FQ"][edition]=len(wire)
        return results


def run(case):
    s=Data(case);d=s.data;n=len(d.steps)
    out=[]
    try:
        for label,q in s.questions:
            folder=s.out/label
            job=s.job([q],n)
            from shared_window_genesis_head import read_digest
            confirmed,_=read_digest(d.trust.origin,d.dates[n],d.pins[-1][1],s.links[n],d.cfg[2])
            gold=[confirmed,job.truth[0]]
            row=dict(name=label,epoch=q[0],raw=q[1],key=q[3].decode(),lo=q[4],hi=q[5],last=q[6],
                     raw_outputs=len(job.truth[0]),answer_sha256=sha256(encode(gold)).hexdigest(),
                     controls=s.controls(label,q,folder,gold),profiles={})
            for profile,approved in (("full_IV",False),("allowed_suffix",True)):
                options,total=s.choose(job,approved);chosen={}
                for preprice,obj,mask,convention in options:
                    for kind,(wire,codec) in formats(obj).items():
                        if kind not in chosen or len(wire)<len(chosen[kind][0]):
                            chosen[kind]=(wire,codec,mask,convention,obj)
                report={}
                for kind,(wire,codec,mask,conv,obj) in chosen.items():
                    stats=check(s.cfg,[q],wire,approved,[gold[0],job.truth])
                    (folder/(profile+"-"+kind+".wire")).write_bytes(wire)
                    report[kind]=dict(bytes=len(wire),codec=codec,mask=mask,names=conv,stats=stats,
                                      skipped_sha_blocks=sum(r[-1] for r in stats),wire_sha256=sha256(wire).hexdigest())
                row["profiles"][profile]=dict(candidates=total,**report)
                print(case,label,profile,[r["bytes"] for r in report.values()],flush=True)
            (folder/"report.json").write_text(json.dumps(row,indent=2)+"\n");out.append(row)
        (s.out/"report.json").write_text(json.dumps(dict(case=d.name,dates=d.dates[1:],original_CARRY=d.trust.raw_image.hex(),
                    parent_sha256=sha256(d.steps[-1][2]).hexdigest(),cohorts=out),indent=2)+"\n")
    finally:d.raw.close()


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
