"""Build complete physical archives from genuine signed sources and check detached historical responses."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from copy import deepcopy
from dataclasses import astuple
from hashlib import sha256
import json
import os
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

import backward_radix_read as api
import backward_radix_source as source
from backward_radix_nav import Navigation
from backward_radix_service import Archive as Publisher
from backward_radix_store import Common, compact_semantics, sparse_archives, write
from check_causal_cochange_origin import public
from check_causal_native_archive import authority as original_authority
from check_ct_certified_service import policy as mapper
from compare_backward_origin import check_input
from compare_backward_workload import AREA as EARLIER, NAMES, decompress, schedule
import checkpoint_manifest
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
import fork_checkpoint
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import verify_raw_records


REPO = Path(__file__).resolve().parents[2]
AREA = REPO/"tmp/backward-radix-store-2026-11-25"
LARGE = {v:k for k,v in NAMES.items()}
SMALL = {"sabre16":("sabre",16), "go144":("go",144), "sabre464":("sabre",464)}


def small_inputs(name):
    case,n = SMALL[name]
    job = source.prepare(case,n)
    _,trust,wasm,driver,notes = public(case)
    labels = []
    with mapper(driver,wasm,trust.policy) as project:
        for a in range(0,n,128):
            labels.extend(project(job.records[a:a+128]))
    folder = source.AREA/name
    verified = (folder/"receipt").read_bytes() if (folder/"receipt").exists() else None
    if verified:
        require(source.stock_journal(folder/"receipt") == job.expected,"different enrolled original backward source")
    else:
        require((folder/"journal").read_bytes()==job.expected,"different original VM execution")
    signed = source.bind(job.expected,trust,job.original.signed,notes)
    role = [b"RdPrior1",case,list(astuple(trust)),job.original.signed,job.original.parent.read_bytes(),
            verified,source.IMAGE.read_text().strip(),list(job.dates)]
    direct = dict(records=job.records,labels=labels,dates=list(job.dates),cuts=job.cuts,
                  source=role,signed=signed,journal=job.expected,base=job.original.names)
    return direct


def large_inputs(name):
    case = LARGE[name]
    parent = EARLIER/case
    cfg = decode((parent/"public.cfg").read_bytes())
    last = max(int(p.name.split("-")[1]) for p in parent.glob("source-[0-9]*"))
    packet = decompress((parent/f"source-{last}").read_bytes())
    raw,labels,signed,_ = check_input(cfg,packet)
    dates,n,records,terminal,signature,sides,*anchor = packet
    sig,frames,operator,_ = original_authority(case,dates)
    require(sig==signature and raw.root()==terminal and not sides and not anchor,"different genuine signed raw release")
    scopes = decode((parent/f"compile-{last}.scopes").read_bytes())
    role = [b"RdReplay",cfg[0],cfg[2],sig,frames,operator.read_bytes(),list(dates)]
    return dict(records=records,labels=labels,dates=dates,cuts=None,scopes=scopes,source=role,signed=signed,
                journal=None,schedule=decode((parent/"schedule").read_bytes()))


def compile_source(data):
    records = data["records"]
    labels = data["labels"]
    dates = data["dates"]
    all_positions = defaultdict(list)
    raw = Directory(TreeHash,True)
    owner = Publisher(1)
    row = owner.writer.last
    chain = fork_checkpoint.EMPTY_CHAIN
    cuts = [source.Cut(0,0,row.seq,row.slots,TreeHash.empty,chain,row.root)]
    policy = data["source"][2] if data["source"][0] == b"RdReplay" else data["source"][2][1]
    if data["source"][0] == b"RdPrior1":
        from detached_graph_read import Trust
        policy = Trust(*data["source"][2]).policy
    start = 0
    for i,end in enumerate(dates,1):
        groups = defaultdict(list)
        for p in range(start,end):
            raw.append_leaf(TreeHash.leaf(records[p]))
            for k in set(labels[p]):
                groups[k].append(p)
                all_positions[k].append(p)
        manifest,_ = checkpoint_manifest.make(policy,start,records[start:end],labels[start:end])
        chain = fork_checkpoint.append(chain,manifest.statement())
        native = owner.publish(end,groups)
        cut = source.Cut(i,end,native.seq,native.slots,raw.root(),chain,native.root)
        if data["cuts"] is not None:
            require(cut==data["cuts"][i],"fresh original mapping disagrees with source journal")
        else:
            scope = data["scopes"][i-1]
            require([end,cut.raw,cut.seq,cut.last]==scope[:4],"different independently enrolled source or directory")
        cuts.append(cut)
        start=end
    if "base" in data:
        require(dict(all_positions)==data["base"],"fresh WASM projection differs from original authorized CARRY")
    return owner,raw,cuts,all_positions


def build(name,g,gr,post_roots):
    base = AREA/name
    base.mkdir(parents=True,exist_ok=True)
    start,cpu = perf_counter(), process_time()
    data = small_inputs(name) if name in SMALL else large_inputs(name)
    authority_s = perf_counter()-start
    owner,raw,cuts,posts = compile_source(data)
    material_s = perf_counter()-start-authority_s
    tag = f"store-{g}-{gr}-{int(post_roots)}"
    archive = base/tag
    clock = perf_counter()
    report = write(archive,owner,data["records"],cuts,data["source"],grain=g,raw_grain=gr,post_roots=post_roots)
    physical_s = perf_counter()-clock
    plan = list(data.get("schedule") or schedule(data["dates"],posts,raw))
    # Include the genesis release and a genuine complete cut at every release on the two short schedules.
    if name in SMALL:
        plan.append(["genesis",0,0,TreeHash.empty,[[b"!empty",0,0,False]]])
        samples = sorted(posts,key=lambda k:(-len(posts[k]),k))[:3]
        for c in cuts[1:]:
            plan.append(["source",c.index,c.end,c.raw,
                         [[k,max(0,c.end-8),c.end,False] for k in [*samples,b"~unissued~"]]])
    expected = []
    for label,e,n,r,qs in plan:
        require((n,r)==(cuts[e].end,cuts[e].raw),"wrong old workload")
        answer = []
        for k,a,b,last in qs:
            ps=posts.get(k,())
            taken=ps[bisect_left(ps,a):bisect_left(ps,b)]
            if last:taken=taken[-1:]
            answer.append([[p,sha256(data["records"][p]).digest()] for p in taken])
        expected.append(sha256(encode(answer)).digest())
    original_scope = [[]] if "scopes" not in data else [s[5] for s in data["scopes"]]
    truth = [plan,[list(astuple(c)) for c in cuts],expected,data["journal"],data["signed"],original_scope]
    (base/"reference").write_bytes(encode(truth))
    report.update(name=name,method=tag,source_wall_s=authority_s,compile_wall_s=material_s,physical_wall_s=physical_s,
                  process_cpu_s=process_time()-cpu,records=len(data["records"]),keys=len(posts),epochs=len(cuts)-1,
                  occurrences=sum(map(len,posts.values())),versions=len(owner.bank),signed_size=data["signed"],
                  verified_backward_receipt=bool(data["journal"] and data["source"][5]))
    (base/(tag+"-build.json")).write_text(json.dumps(report,indent=2)+"\n")
    print(name,tag,report["records"],sum(report["physical"].values()),"B",flush=True)


def isolated(case,tag):
    folder = AREA/case
    from bench_backward_radix_store import measure
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/"result"
        proc = run([sys.executable,Path(__file__).resolve().with_name("bench_backward_radix_store.py"),"sample",
                    folder/tag,folder/"reference",path],cwd=tmp,capture_output=True)
        require(proc.returncode==0,proc.stderr.decode()[-1600:])
        report=json.loads(path.read_text())
    (folder/(tag+"-cold.json")).write_text(json.dumps(report,indent=2)+"\n")
    print(case,tag,report["verified_windows"],report["raw_bodies"],"checked",flush=True)


def install_file(src,dst):
    if dst.exists():
        require(dst.samefile(src) or dst.read_bytes()==src.read_bytes(),"different physical control file")
    else:
        os.link(src,dst)


def prepare_control(name,tag):
    from native_history_exits import Exits,EXIT
    from native_version_pages import ROW,Versions
    from vindex_external_audit import ExternalAudit
    base=AREA/name
    install=base/"native-controls"
    install.mkdir(exist_ok=True)
    dates=[row[1] for row in decode((base/"reference").read_bytes())[1]][1:]
    if name in LARGE:
        case=LARGE[name]
        original=(REPO/"tmp/vindex-stateless-map-2026-11-24/native" if case=="go" else
                  REPO/"tmp/trillian-external-audit-2026-11-23"/name/"dated")
        origin=REPO/"tmp/native-history-page-layout-2026-11-24"/(case+"-4096-1024-256")
        paths={kind:origin/kind for kind in ("old-edges","placed-hashes","aligned-shelves")}
    else:
        data=small_inputs(name)
        original=base/"producer-native"
        if not (original/"roots").exists():
            db=ExternalAudit(original)
            try:
                events=sorted((k,1+bisect_left(dates,p+1),p) for p,labels in enumerate(data["labels"]) for k in set(labels))
                db.build(events,len(dates))
            finally:db.close()
        h=Versions(original);exits=Exits(h)
        origin=base/"trained-pages";origin.mkdir(exist_ok=True)
        paths={kind:origin/kind for kind in ("old-edges","placed-hashes")}
        for kind,where in paths.items():
            if not (where/"roots").exists():
                placed=kind=="placed-hashes"
                weights=dict(exits.placed_prices if placed else {arc:EXIT.size*w for arc,w in exits.arcs.items()})
                partition,_=h.tree.partition(weights,1024,row=ROW.size,entry=0,digest=EXIT.size)
                exits.pack(partition,4096,where,place_hashes=placed)
    db=ExternalAudit(original,existing=True)
    try:pins=[db.root(i)[1] for i in range(len(dates)+1)]
    finally:db.close()
    reference=decode((base/"reference").read_bytes())
    if name in LARGE:
        require(pins[1:]==reference[-1],"native page controls differ from independently issued stock snapshots")
    (base/"mpt-pins").write_bytes(encode(pins))
    for kind,where in paths.items():
        archive=install/kind
        archive.mkdir(exist_ok=True)
        for part in ("pages","roots"):install_file(where/part,archive/part)
        for part in ("keys","values"):install_file(original/part,archive/part)
    ptr=install/"original"
    ptr.mkdir(exist_ok=True)
    for part in ("roots","nodes","keys","values"):install_file(original/part,ptr/part)
    for p in list(paths)+["original"]:
        dest=install/p
        for k in Common.filenames:
            install_file(base/tag/k,dest/k)
    if name in LARGE:
        compact_control(name,original,base/tag)
    print(name,"placed original native controls",list(paths),flush=True)


def compact_control(name,original,common_store):
    # Give the original lifetime cache the same packed postings and physical
    # subtrees. Leaf roots may always be derived from those common bytes.
    from vindex_dated_storage import COMMON,_Sections,_packed,_rank,_write
    from vindex_lifetime_cache import MAGIC,_Words
    case=LARGE[name]
    layout=REPO/"tmp/native-lifetime-minmax-2026-11-25"/case
    root=AREA/name/"native-controls"
    for mode,source in (("lifetime","0-direct"),("lifetime","half-direct"),("lifetime","pins"),
                        ("cut","0-direct"),("cut","half-direct"),("cut","pins"),("cut","none")):
        dest=root/(mode+"-"+source)
        dest.mkdir(exist_ok=True)
        meta=_Sections(layout/"common",(COMMON,),mapped=True,meter=False)
        try:
            identity,j,g,epochs=meta.config
            parts={}
            for key in ("root_ids","branch_sites","bits","leaf_sites","name_offsets","counts"):
                if mode=="cut" and key in ("name_offsets","counts"):continue
                at,n,*shape=meta.tables[key]
                parts[key]=(meta.take(at,n),shape)
            if mode=="cut":
                literal=(original/"keys").read_bytes();names=bytearray();offsets=[0]
                for k in range(meta.tables["name_offsets"][2]):
                    at=meta.number("name_offsets",k)
                    n=int.from_bytes(literal[at:at+2],"big")
                    names.extend(literal[at+2:at+2+n]);offsets.append(len(names))
                (dest/"keys").write_bytes(names)
                parts["name_offsets"]=_packed(offsets)
            _write(dest/"common",COMMON,meta.config,parts)
            if source=="pins":
                mask=bytearray(j+g)
                for e in range(epochs+1):
                    index=meta.number("root_ids",e)
                    if index:mask[index-1]=1
                full=_Words(layout/"0-direct",(MAGIC,),mapped=True,meter=False)
                try:digests=b"".join(full.get(i) for i,yes in enumerate(mask) if yes)
                finally:full.close()
                _write(dest/"cache",MAGIC,[identity,j+g],dict(present=_rank(mask),words=(digests,[])))
            elif source!="none":install_file(layout/source,dest/"cache")
        finally:meta.close()
        install_file(layout/"rank-derived",dest/"rank-derived")
        if mode!="cut":install_file(original/"keys",dest/"keys")
        for k in Common.filenames:install_file(common_store/k,dest/k)


def sparse(name,tag):
    base=AREA/name
    report=json.loads((base/(tag+"-build.json")).read_text())
    count=report["versions"]
    budgets=sorted({0,1,min(4,count),min(16,count),min(64,count),min(256,count),count})
    result=sparse_archives(base/tag,[(h,base/(tag+"-h"+str(h))) for h in budgets])
    (base/"sparse.json").write_text(json.dumps(result,indent=2)+"\n")
    print(name,[(h,r["saved_roots"]) for h,r in result.items()],flush=True)


def derived(name,tag,*,tail=False):
    base=AREA/name
    sparse=json.loads((base/"sparse.json").read_text())
    reports={}
    suffix="-tail" if tail else "-derived"
    for sample in ("",*("-h"+h for h in sparse)):
        reports[tag+sample]=compact_semantics(base/(tag+sample),base/(tag+sample+suffix),tail=tail)
    (base/(suffix[1:]+".json")).write_text(json.dumps(reports,indent=2)+"\n")
    print(name,{k:sum(z.values()) for k,z in reports.items()},flush=True)


def confirm_laws():
    from backward_radix_store import Archive,block_plan,verify_batch
    from itertools import combinations
    from random import Random
    rng=Random(2551125)
    layouts=0
    for r in range(1,10):
        for _ in range(12):
            last=[0,*[rng.randint(i,r) for i in range(1,r+1)]]
            for h in range(1,r+1):
                mask,dates=block_plan(last,h)
                best=r
                for b in range(r):
                    for piv in combinations(range(1,r),b):
                        if max(q-p for p,q in zip((0,*piv),(*piv,r),strict=True))>h:continue
                        cost=sum(any(v<=d<last[v] for d in piv) for v in range(1,r+1))
                        best=min(best,cost)
                require(sum(mask)==best,"a physical block plan missed a better exhaustive separator set")
                layouts+=1
    results={}
    for name in SMALL:
        root=AREA/name
        plan,cuts,_,journal,_,_=decode((root/"reference").read_bytes())
        base=root/"store-8-8-0"
        data={}
        with Archive(base) as original, Archive(root/"store-8-8-0-h4-tail") as compact:
            repaired_later=0
            for i in range(original.rows):
                row=original.bank[i]
                old=original.bodies[i]
                new=compact.bodies[i]
                require(new==old and compact.bank[i].root==row.root,"missing exact historical raw state")
                if old.successor:
                    slot=original.target(original.epochs-1,old.successor)
                    repaired_later+=slot>=row.slots
            e=original.epochs-1;c=source.Cut(*cuts[e])
            k=next(original.name(s) for s in range(1,original.slots))
            qs=[[k,0,c.end,False],[b"~~zz-archive-check",0,c.end,False]]
            packet=compact.batch(e,c.end,c.raw,qs)
            require(verify_batch(c,qs,packet,journal=journal)[0],"expected returned source members")
            def rejects(fn):
                try:fn()
                except (ValueError,IndexError,TypeError):return True
                raise AssertionError("different native authority or query material accepted")
            altered={}
            wrong=deepcopy(packet);wrong[0][-1]=bytes(32)
            altered["unissued directory root"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            wrong=deepcopy(packet);wrong[0][4]=bytes(32)
            altered["different raw checkpoint"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            wrong=deepcopy(packet);wrong[4][0]+=b"!"
            altered["different original member"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            wrong=deepcopy(packet);wrong[4].pop()
            altered["missing original member"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            wrong=deepcopy(packet);wrong[5]+=bytes(32)
            altered["surplus original branch"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            wrong=deepcopy(packet);wrong[2][1][0][1][2]+=1
            altered["different terminal occurrence count"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            wrong=deepcopy(packet);wrong[2][1][0][1][1]=b"!new-neighbor"
            altered["different temporal successor"]=rejects(lambda:verify_batch(c,qs,wrong,journal=journal))
            old=source.Cut(*cuts[1]);q=[1,old.end,old.raw,k,0,old.end,False,[old.seq,old.slots,bytes(32)]]
            altered["changed old held request"]=rejects(lambda:compact.proof(q))
            results[name]=dict(roots_checked=original.rows,repairs_to_later_slot_same_batch=repaired_later,
                                observed_bound=compact.bank.max_rebuilt,expected_rejections=altered)
    (AREA/"laws.json").write_text(json.dumps(dict(exhaustive_layouts=layouts,originals=results),indent=2)+"\n")
    print(layouts,results,flush=True)


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("build","check","control","sparse","derived","tail","laws"))
    p.add_argument("case",nargs="?",choices=tuple(SMALL)+tuple(LARGE))
    p.add_argument("--grain",type=int,default=8)
    p.add_argument("--raw-grain",type=int,default=8)
    p.add_argument("--post-roots",action="store_true")
    a=p.parse_args()
    if a.action=="laws":confirm_laws()
    elif a.action=="build":
        build(a.case,a.grain,a.raw_grain,a.post_roots)
    elif a.action=="check":
        isolated(a.case,f"store-{a.grain}-{a.raw_grain}-{int(a.post_roots)}")
    elif a.action=="control":
        prepare_control(a.case,f"store-{a.grain}-{a.raw_grain}-{int(a.post_roots)}")
    elif a.action=="sparse":
        sparse(a.case,f"store-{a.grain}-{a.raw_grain}-{int(a.post_roots)}")
    else:
        derived(a.case,f"store-{a.grain}-{a.raw_grain}-{int(a.post_roots)}",tail=a.action=="tail")
