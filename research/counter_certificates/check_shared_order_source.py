"""Register a source-derived rank tree and reopen original signed Go/Sabre complete, latest, and absent windows."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_cochange_resume import wire_digest
from check_cochange_source import data
from check_extended_source_queries import questions
from check_shared_order_frontier import OUT
from check_shared_window_genesis import config
from check_shared_window_service import wanted
from cochange_checkpoint import HOST
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import rank_batch_service as native
from shared_order_frontier import Archive
from shared_order_pairs import build as pair_catalogues,ordinary_pool,pack_dag,reopen
import shared_order_source as shared
import shared_manifest_source as carry
import shared_window_codec as codec
import shared_window_service as window


ENTRY=Path(__file__).resolve()


def child():
    trust=Trust(*caps.decode(Path("trust").read_bytes()));image=Path("native-id").read_text()
    mode=Path("mode").read_text();packet=transport(Path("response").read_bytes())
    if mode=="register":
        held=shared.register(trust,image,Path("stock").resolve(),Path("notes").resolve(),packet)
        return held
    qs=window.read_questions(codec.decode(Path("request").read_bytes()))
    if mode=="fresh-direct":
        ans,stats=native.cold(trust,image,Path("stock").resolve(),Path("notes").resolve(),qs,caps.encode(packet))
        return caps.encode([wire_digest(ans),sum(map(len,ans)),stats])
    if mode.startswith("fresh-"):
        tag,enrollment,packet=packet
        require(tag==b"SOfresh1","incorrect complete enrollment")
        held=shared.register(trust,image,Path("stock").resolve(),Path("notes").resolve(),enrollment)
        pin=sha256(held).digest()
    else:
        held=Path("held").read_bytes();pin=Path("pin").read_bytes()
    if mode=="direct":
        source,_,_=shared.authority(trust,image,pin,held)
        ans,stats=native.read(source,qs,packet[0])
    else:
        ans,stats=shared.receive(trust,image,pin,held,qs,packet)
    return caps.encode([wire_digest(ans),sum(map(len,ans)),stats])


def checked(case,mode,packet,image,*,held=None,requests=None):
    store,_,_,_,_,notes=config(case)
    with TemporaryDirectory() as tmp:
        target=Path(tmp)
        (target/"trust").symlink_to((store/"trust").resolve(strict=True))
        if mode=="register" or mode.startswith("fresh-"):
            (target/"stock").symlink_to(HOST);(target/"notes").symlink_to(notes.resolve(strict=True))
        (target/"mode").write_text(mode);(target/"native-id").write_text(image)
        wire=best_transport(packet)[0]
        (target/"response").write_bytes(wire)
        if requests is not None:
            (target/"request").write_bytes(codec.encode(window.pack_questions(requests))[0])
        if held is not None:
            (target/"held").write_bytes(held);(target/"pin").write_bytes(sha256(held).digest())
        env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"};env.pop("RISC0_DEV_MODE",None)
        verified=subprocess.run([sys.executable,ENTRY,"read"],cwd=target,env=env,capture_output=True)
        require(verified.returncode==0,verified.stderr.decode(errors="replace"))
        return verified.stdout,len(wire)


def run(case):
    s,manifests,source_file=data(case,144 if case=="go" else 464)
    image=s.images["ordinary"]
    rowdata=[]
    for i,(v,names) in enumerate(zip(s.raw,s.labels,strict=True)):
        if names:
            rowdata.append([i,TreeHash.leaf(v),sorted(set(map(route,names)))])
    setup=[b"SOreg001",s.receipts["ordinary"].read_bytes(),s.signature,carry.encode(manifests),rowdata]
    held,boot=checked(case,"register",setup,image)
    records=shared.records(manifests,rowdata)
    trees={k:Archive(records,k) for k in ("chronological","keyed","morton")}
    left,right,shared_nodes=pair_catalogues(trees["morton"],max(1,(len(records)-1).bit_length()))
    trees["paired"]=(left,right)
    old_pool,old_ptrs=ordinary_pool(trees["chronological"],trees["keyed"])
    old_file=pack_dag(trees["morton"].rows,old_pool,old_ptrs)
    new_file=pack_dag(trees["morton"].rows,left.pool,[left.top,right.top])
    assert reopen(old_file)==[trees["chronological"].root,trees["keyed"].root] and reopen(new_file)==[left.root,right.root]
    (OUT/(case+"-conventional.dag")).write_bytes(old_file);(OUT/(case+"-paired.dag")).write_bytes(new_file)
    _,root,dual=shared.authority(s.trust,image,sha256(held).digest(),held)
    assert root==trees["morton"].root and dual==shared.pair(trees["chronological"].root,trees["keyed"].root)
    report=dict(raw_rows=len(s.raw),occurrences=len(records),operator_size=s.sources["ordinary"][2],
                original_carry=sha256(source_file.read_bytes()).hexdigest(),ordinary_issuer=image,
                setup_bytes=boot,held_bytes=len(held),held_digest=sha256(held).hexdigest(),paired=shared_nodes,sets={})
    report["conventional_unique_joins"]=len(old_pool.forks)+1
    report["reopened_occurrence_archives"]=dict(conventional_bytes=len(old_file),paired_bytes=len(new_file),
        conventional_sha256=sha256(old_file).hexdigest(),paired_sha256=sha256(new_file).hexdigest())
    for label,qs in (("rare",questions(s,"ordinary",False)),("popular",questions(s,"ordinary",True)),
                     ("all",s.requests["ordinary"])):
        gold=wanted(s,qs);check=wire_digest(gold)
        methods={}
        for mode in ("morton","dual","paired","direct"):
            pack=[native.build(s,qs)[0]] if mode=="direct" else shared.prove(s,trees,qs,mode)
            result,size=checked(case,mode,pack,image,held=held,requests=qs)
            digest,count,stats=caps.decode(result)
            assert digest==check and count==sum(map(len,gold))
            methods[mode]=dict(response_bytes=size,work=stats)
            if mode in ("morton","paired","direct") and label in ("rare","all"):
                bundled=([b"RBcold01",setup[1],s.signature,pack[0]] if mode=="direct" else
                         [b"SOfresh1",setup,pack])
                fresh,total=checked(case,"fresh-"+mode,bundled,image,requests=qs)
                fresh_digest,fresh_count,_=caps.decode(fresh)
                assert (fresh_digest,fresh_count)==(digest,count)
                methods[mode]["complete_cold_bytes"]=total
        report["sets"][label]=dict(queries=len(qs),returned=sum(map(len,gold)),digest=check,methods=methods)
        print(case,label,{k:v["response_bytes"] for k,v in methods.items()},flush=True)
    wrong=[]
    def bad(name,f):
        try:
            f()
        except (ValueError,AssertionError,IndexError,TypeError):
            wrong.append(name)
        else:raise AssertionError(name)
    qs=questions(s,"ordinary",True);answer=shared.prove(s,trees,qs,"morton")
    pin=sha256(held).digest()
    def read(q,resp):
        return shared.receive(s.trust,image,pin,held,q,resp)
    q=deepcopy(qs);q[-1][2]=bytes(32);bad("wrong CT/raw pin",lambda:read(q,answer))
    q=deepcopy(qs);q[-1][-1]=bytes(32);bad("wrong genuine auxiliary pin",lambda:read(q,answer))
    v=deepcopy(answer);qpart=caps.decode(v[-1]);qpart[2][2].pop();v[-1]=caps.encode(qpart)
    bad("missing posting or guard",lambda:read(qs,v))
    v=deepcopy(answer);v[1]="dual";bad("substituted ranked order",lambda:read(qs,v))
    v=deepcopy(answer);qpart=caps.decode(v[-1]);idx=next(i for i,t in enumerate(qpart[1]) if type(t) is list and t[0]<t[1])
    qpart[1][idx][0]+=1;v[-1]=caps.encode(qpart);bad("omitted first matching occurrence",lambda:read(qs,v))
    v=deepcopy(answer);qpart=caps.decode(v[-1]);qpart[-1][0][1]+=b"x";v[-1]=caps.encode(qpart)
    bad("substituted returned original bytes",lambda:read(qs,v))
    v=deepcopy(rowdata);v.pop();bad("omitted original normalization",lambda:shared.records(manifests,v))
    report["rejected"]=wrong
    OUT.mkdir(exist_ok=True,parents=True);(OUT/(case+".json")).write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case",choices=("go","sabre","read"));case=parser.parse_args().case
    if case=="read":
        sys.stdout.buffer.write(child())
    else:run(case)
