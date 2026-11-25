"""Generate and verify complete signed-source historical requests in separate fresh readers."""

from base64 import b64encode
from bisect import bisect_left
from contextlib import ExitStack
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
from resource import getrusage, RUSAGE_SELF
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from backward_radix_source import Cut, bind
from backward_radix_store import Archive, Common, page_hits, verify_batch
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import decode, encode
from packed_digit_runs import require
from types import SimpleNamespace


REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve()


def stats(start,cpu):
    return {"wall_s":perf_counter()-start, "cpu_s":process_time()-cpu}


def track(src):
    pages = set()
    original = src.read
    def read(at,size):
        if size:pages.update(range(at//4096,(at+size-1)//4096+1))
        return original(at,size)
    src.read = read
    return pages


def metered(store):
    sources=[store.meta,store.common.meta,*store.files.values(),*store.common.files.values()]
    bank=store.bank.source
    return [s.pages for s in sources]+[bank.pages if hasattr(bank,"pages") else track(bank),track(store.nav.source)]


def serve(store_path,schedule,destination):
    # The producer is given the archive and requests. Oracle results and older layouts stay outside this process.
    plan=decode(Path(schedule).read_bytes())
    out=Path(destination)
    start,cpu=perf_counter(),process_time()
    with Archive(store_path,mapped=False) as db:
        setup=stats(start,cpu)
        pages=metered(db)
        packets=[]
        for i,(label,e,n,pin,questions) in enumerate(plan):
            for seen in pages:seen.clear()
            start,cpu=perf_counter(),process_time()
            data=db.batch(e,n,pin,questions)
            timing=stats(start,cpu)
            wire=encode(data)
            (out/str(i)).write_bytes(wire)
            packets.append(dict(case=label,epoch=e,size=n,keys=len(questions),raw_bodies=len(data[-2]),
                                bytes=len(wire),proof_sha256=sha256(wire).hexdigest(),pages4096=sum(map(len,pages)),**timing))
        observed={"root_restores":db.bank.lookups,"max_original_rows_per_restore":db.bank.max_rebuilt,
                  "peak_query_restored_roots":db.bank.peak_batch_roots,
                  "total_original_rows_recomputed":db.bank.rebuilt} if hasattr(db.bank,"limit") else {}
        (out/"server.json").write_text(json.dumps(dict(startup=setup,packets=packets,
                  rss_kib=getrusage(RUSAGE_SELF).ru_maxrss,**observed)))


def trusted(name):
    case="go" if name.startswith("go") else "sabre"
    store=REPO/"tmp/horizon-projection-2026-11-21"/(case+"128")/"trust"
    wasm=(REPO/"tmp/ct-semantic-vm-2026-11-18/sumdb.wasm" if case=="go" else
          REPO/"tmp/typed-belt-argument-2026-11-18/ct-golden.wasm")
    driver=REPO/"tmp/ct-semantic-vm-2026-11-18/reader-policy"
    notes=REPO/"tmp/monotone-graph-2026-11-21/go-note/check"
    host=REPO/"tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host"
    image=(REPO/"tmp/backward-radix-source-2026-11-25/approved/backward_radix_source.id").read_text().strip()
    return Trust(*decode(store.read_bytes())),wasm,driver,notes,host,image


def validate_origin(path,cuts,expected_journal,expect_size):
    from check_backward_radix_store import compile_source
    from check_ct_certified_service import policy as mapper
    from vindex_cold_windows import authenticate_raw
    import fork_checkpoint
    start,cpu=perf_counter(),process_time()
    name=path.parent.name
    trust,wasm,driver,notes,host,image=trusted(name)
    require(sha256(wasm.read_bytes()).digest()==trust.policy, "unregistered historical mapper")
    with Common(path,mapped=True,meter=False) as files:
        role=files.authority()
        dates=role[-1]
        require(dates==[c.end for c in cuts[1:]],"unrelated registered date sequence")
        prior=None
        guest=None
        if role[0]==b"RdPrior1":
            _,case,rules,signature,old,new,reported,_=role
            require(encode(list(astuple(trust)))==encode(rules) and reported==image,"different installed image or policy")
            with TemporaryDirectory() as tmp:
                f=Path(tmp)/"receipt";f.write_bytes(old)
                prior=verified_journal(host,trust.raw_image.hex(),f)
                if new is not None:
                    f.write_bytes(new);guest=verified_journal(host,image,f)
            signed=bind(guest or expected_journal,trust,signature,notes)
            require(signed==expect_size and (guest is None or guest==expected_journal),"wrong original signed source")
        else:
            require(role[0]==b"RdReplay" and role[2]==trust.policy, "unknown signed raw replay policy")
            signed=authenticate_raw(role[1],dates[-1],cuts[-1].raw,role[3],notes)
            require(signed==expect_size,"wrong external archived original head")
        signature_cost=stats(start,cpu)
        replay_start,replay_cpu=perf_counter(),process_time()
        rows = [files.raw(i) for i in range(files.raw_count)]
    labels=[]
    with mapper(driver,wasm,trust.policy) as project:
        for at in range(0,len(rows),128):labels.extend(project(rows[at:at+128]))
    owner,_,truth,_=compile_source(dict(records=rows,labels=labels,dates=dates,cuts=cuts,source=role))
    require(truth==cuts,"independent signed replay disagrees with historical native roots")
    if prior is not None:
        require(prior==fork_checkpoint.source_journal(trust.policy,dates[-1],len(dates),truth[-1].chain),
                "registered CARRY proof does not license the original historical mapper")
    return dict(signed_size=signed,verified_backward_receipt=guest is not None,
                signed_source_and_existing_receipts=signature_cost,full_independent_replay=stats(replay_start,replay_cpu),
                verified_release_count=len(cuts),verified_rows=len(owner.bank))


def measure(store,reference,output):
    store=Path(store).resolve()
    plan,cut_wire,wanted,journal,signed,_=decode(Path(reference).read_bytes())
    cuts=[Cut(*x) for x in cut_wire]
    with TemporaryDirectory() as tmp:
        dest=Path(tmp)
        requests=dest/"questions"
        requests.write_bytes(encode(plan))
        proc=run([sys.executable,HERE,"serve",store,requests,dest],cwd=tmp,capture_output=True)
        require(proc.returncode==0,proc.stderr.decode()[-1600:])
        report=json.loads((dest/"server.json").read_text())
        report["source"]=validate_origin(store,cuts,journal,signed)
        total=keys=0
        for i,(_,e,n,pin,questions) in enumerate(plan):
            packet=decode((dest/str(i)).read_bytes())
            require((n,pin)==(cuts[e].end,cuts[e].raw),"caller selected another original release")
            begin,cp=perf_counter(),process_time()
            got=verify_batch(cuts[e],questions,packet,journal=journal)
            report["packets"][i]["verifier"]=stats(begin,cp)
            d=sha256(encode([[[p,sha256(body).digest()] for p,body in group] for group in got])).digest()
            require(d==wanted[i],"detached proof differs from an independent raw/mapping answer")
            total+=sum(map(len,got));keys+=len(questions)
        report.update(raw_bodies=total,verified_windows=keys)
        Path(output).write_text(json.dumps(report,indent=2)+"\n")


class Native:
    def __init__(self,folder):
        from bench_vindex_dated_storage import Original
        from native_history_exits import ExitReader,PlacedReader
        from vindex_external_audit import EMPTY,U64
        self.stack=ExitStack()
        self.common=Common(folder,mapped=False)
        self.stack.callback(self.common.close)
        self.pages={}
        self.kind=Path(folder).name
        self.folder=Path(folder)
        if self.kind=="original":
            self.index=Original(self.folder,False)
            def batch(epoch,keys):
                index=self.index
                rid=U64.unpack(index.files["roots"].take(8*(index.epochs-epoch),8))[0]
                return (index.node(rid)[-1] if rid else EMPTY),[index.lookup(epoch,k) for k in keys]
            self.batch=batch
            for k,f in self.index.files.items():
                f.meter=True;self.pages[k]=f.pages
        elif self.kind.startswith(("lifetime-","cut-")):
            from vindex_dated_storage import Archive as Dated
            from vindex_lifetime_cache import Reader
            common=self.common
            derived=self.kind.startswith("cut-")
            empty=self.kind=="cut-none"
            dates=[0,*common.authority()[-1]] if derived else ()
            class PackedPostingReader(Reader):
                store_names=("keys",)
                def __init__(self,folder):
                    if empty:
                        Dated.__init__(self,folder,folder,"rank",leaf_hashes=False,mapped=False,meter=True)
                        self.words=SimpleNamespace(get=lambda _:None,reset=lambda:None,close=lambda:None,pages=set())
                        self.reset()
                    else:Reader.__init__(self,folder,folder,"cache",mapped=False,meter=True)
                def _leaf(self,i,requested=None,*,key_id=None):
                    v=i-self.j
                    k=self.meta.rank("leaf_sites",v)-1 if key_id is None else key_id
                    offset=self.meta.number("name_offsets",k)
                    names=self.store["keys"]
                    count_base=common.meta.number("position_starts",k+1)
                    if derived:
                        key=names.take(offset,self.meta.number("name_offsets",k+1)-offset)
                        right=common.meta.number("position_starts",k+2)
                        n=bisect_left(common.positions,self.original_end,count_base,right)-count_base
                    else:
                        size=int.from_bytes(names.take(offset,2),"big")
                        key=names.take(offset+2,size)
                        n=self.meta.number("counts",v)
                    h=common.post_root(k+1,0,n)
                    return key,(8*count_base,0,n,h)
            self.index=PackedPostingReader(self.folder)
            def batch(e,keys):
                if derived:self.index.original_end=dates[e]
                if derived and getattr(self,"held_map_root",None) is not None:
                    self.index.reset()
                    response=self.held_map_root,[self.index.lookup(e,k) for k in keys]
                else:response=self.index.batch(e,keys)
                for key,f in dict(meta=self.index.meta,map=self.index.map,cache=self.index.words,
                                  keys=self.index.store["keys"]).items():
                    self.pages[key]=f.pages
                return response
            self.batch=batch
        else:
            reader=ExitReader if self.kind=="old-edges" else PlacedReader
            self.index=reader(self.folder,self.folder,physical_block=4096)
            self.batch=self.index.batch
            original=self.index._take
            def read(k,at,n):
                if n:self.pages.setdefault(k,set()).update(range(at//4096,(at+n-1)//4096+1))
                return original(k,at,n)
            self.index._take=read
        self.stack.callback(self.index.close)
        for k,f in self.common.files.items(): self.pages[k]=f.pages
        self.pages["data-index"]=self.common.meta.pages

    def close(self):
        self.stack.close()

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()

    def proof(self,e,n,pin,questions):
        from laminar_rank_log import frontier
        root,items=self.batch(e,[q[0] for q in questions])
        points=[];pages=[];ranks=set()
        for (value,proof,ticket),(_,lo,hi,latest) in zip(items,questions,strict=True):
            points.append([value,proof])
            page=self.common.page_from_ticket(ticket,lo,hi,latest)
            pages.append(None if page is None else [page.before,page.hits,page.after,page.hidden,page.ops])
            ranks.update(page_hits(page,lo,hi,latest))
        ids=sorted(ranks)
        cut=SimpleNamespace(n=n,root=pin,subroot=self.common.raw_root)
        return [root,points,pages,[self.common.raw(p) for p in ids],frontier(cut,ids)]


def native_serve(store,requests,out):
    plan=decode(Path(requests).read_bytes())
    folder=Path(out)
    start,cp=perf_counter(),process_time()
    with Native(store) as db:
        setup=stats(start,cp)
        data=[]
        for i,(label,e,n,pin,qs,*held) in enumerate(plan):
            require(len(held)<=1 and (not held or type(held[0]) is bytes and len(held[0])==32),"invalid held point scope")
            db.held_map_root=held[0] if held else None
            for s in db.pages.values():s.clear()
            start,cp=perf_counter(),process_time()
            packet=db.proof(e,n,pin,qs)
            cost=stats(start,cp)
            counters={}
            if hasattr(db.index,"leaf_calls"):
                counters=dict(native_total_map_hashes=db.index.hash_calls,
                              native_added_branches=db.index.hash_calls-db.index.leaf_calls,native_added_leaves=db.index.leaf_calls,
                              native_map_compression_blocks=db.index.sha_blocks)
            wire=encode(packet)
            (folder/str(i)).write_bytes(wire)
            data.append(dict(label=label,epoch=e,size=n,keys=len(qs),bytes=len(wire),raw_bodies=len(packet[-2]),
                             pages4096=sum(map(len,db.pages.values())),**cost,**counters))
        (folder/"server.json").write_text(json.dumps(dict(startup=setup,packets=data,
                     rss_kib=getrusage(RUSAGE_SELF).ru_maxrss)))


def native_verify(root,n,raw,qs,packet):
    from vindex_external_audit import verify_lookup
    from vindex_history import Opening,verify_positions,verify_raw_records
    from laminar_rank_log import hashes
    claim,points,pages,bodies,sides=packet
    require(claim==root and len(qs)==len(points)==len(pages),"different original VIndex target")
    groups=[]
    for (k,lo,hi,latest),(value,proof),fields in zip(qs,points,pages,strict=True):
        verify_lookup(root,k,value,proof)
        page=Opening(fields[0],tuple(fields[1]),fields[2],tuple(fields[3]),fields[4]) if fields is not None else None
        groups.append(tuple(verify_positions(value,0,n,lo,hi,latest,page)))
    needed=tuple(sorted(set(p for group in groups for p in group)))
    rows=dict(verify_raw_records(n,raw,needed,tuple(bodies),hashes(sides)))
    return [[(p,rows[p]) for p in group] for group in groups]


def signed_original(store,pins,cuts):
    from check_ct_native_transitions import AREA as CT
    from vindex_signed_extension import AREA as GO
    with Native(store) as db:
        role=db.common.authority()
        if role[0]==b"RdPrior1":return None
        _,origin,_,_,held,registered,dates=role
        tool=REPO/(GO/"offline-native" if origin=="go" else CT/"signed-scopes")
        pub=REPO/(GO/"all-multi-operator.pub" if origin=="go" else CT/origin/"operator.pub")
        require(pub.read_bytes()==registered,"different original registered operator")
        expected=[];frames=[]
        for end,items in held:
            e=bisect_left(dates,end)+1
            names=list(items)
            native,points=db.batch(e,[k.encode() for k in names])
            require(pins[e]==native and cuts[e].end==end,"wrong signed response epoch")
            scope=dict(Size=end,Map=native.hex(),Raw=cuts[e].raw.hex())
            windows={}
            for k,(v,p,_) in zip(names,points,strict=True):
                old,continuations=items[k]
                head,tail=old.split(b"\n\n",1)
                rows=[head.splitlines()[0],b"proof "+b64encode(p) if p else b"proof"]
                if v is not None:rows.append(k.encode()+b" "+b64encode(v))
                require(b"\n".join(rows)+b"\n\n"+tail==old,"different signed original key proof bytes")
                windows[k]=dict(Keys=b64encode(old).decode(),Pages=[b64encode(x).decode() for x in continuations])
            frames.append(dict(**scope,Windows=windows));expected.append(scope)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"pins";path.write_text(json.dumps(expected))
        cmd=[tool,pub,path,*([] if origin=="go" else [origin])]
        result=run(cmd,input=json.dumps(frames).encode(),capture_output=True,check=True,cwd=tmp)
        return json.loads(result.stdout)


def native_measure(store,reference,pinfile,output,held=False):
    store=Path(store).resolve()
    plan,wire,wanted,_,_,_=decode(Path(reference).read_bytes())
    pins=decode(Path(pinfile).read_bytes())
    cuts=[Cut(*c) for c in wire]
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        qs=work/"requests";qs.write_bytes(encode([[*q,pins[q[1]]] for q in plan] if held else plan))
        p=run([sys.executable,HERE,"native-serve",store,qs,work],cwd=tmp,capture_output=True)
        require(p.returncode==0,p.stderr.decode()[-1400:])
        rows=json.loads((work/"server.json").read_text());nqueries=total=0
        for i,(_,e,n,raw,questions) in enumerate(plan):
            item=decode((work/str(i)).read_bytes())
            start,cp=perf_counter(),process_time()
            got=native_verify(pins[e],n,raw,questions,item)
            rows["packets"][i]["verifier"]=stats(start,cp)
            digest=sha256(encode([[[p,sha256(b).digest()] for p,b in group] for group in got])).digest()
            require(digest==wanted[i],"original native service returned different physical rows")
            nqueries+=len(questions);total+=sum(map(len,got))
        rows.update(physical={p.name:p.stat().st_size for p in store.iterdir() if p.is_file()},
                    signed_original_pages=signed_original(store,pins,cuts),raw_bodies=total,verified_windows=nqueries)
        Path(output).write_text(json.dumps(rows,indent=2)+"\n")


def equivalence(base,alternative,reference,output,indices=""):
    old=Path(base);new=Path(alternative)
    plan,wire,answers,journal,_,_=decode(Path(reference).read_bytes())
    cuts=[Cut(*c) for c in wire]
    if indices:
        ids=list(map(int,indices.split(",")))
        plan=[plan[i] for i in ids];answers=[answers[i] for i in ids]
    with TemporaryDirectory() as tmp:
        w=Path(tmp)
        query=w/"queries";query.write_bytes(encode(plan))
        outputs=[]
        for i,path in enumerate((old,new)):
            dest=w/str(i);dest.mkdir()
            proc=run([sys.executable,HERE,"serve",path.resolve(),query,dest],cwd=tmp,capture_output=True)
            require(proc.returncode==0,proc.stderr.decode()[-1300:])
            outputs.append(dest)
        report=json.loads((outputs[-1]/"server.json").read_text())
        for i,(_,e,_,_,qs) in enumerate(plan):
            a=(outputs[0]/str(i)).read_bytes()
            b=(outputs[1]/str(i)).read_bytes()
            require(a==b,"derived physical archive changed the original proof bytes")
            groups=verify_batch(cuts[e],qs,decode(b),journal=journal)
            require(sha256(encode([[[p,sha256(body).digest()] for p,body in g] for g in groups])).digest()==answers[i],
                    "different genuine historical response")
        report["physical"]={f.name:f.stat().st_size for f in new.iterdir()}
        Path(output).write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    action,*args=sys.argv[1:]
    if action=="serve":serve(*args)
    elif action=="sample":measure(*args)
    elif action=="native-serve":native_serve(*args)
    elif action=="native":native_measure(*args)
    elif action=="equal":equivalence(*args)
    else:raise ValueError("unknown historical archive experiment")
