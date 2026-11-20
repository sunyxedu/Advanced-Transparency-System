"""Verify independently served source forks and the directory proof for every requested publication."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as svc
import compact_checkpoint_query as cold
from ct_semantic_index import verified_journal
import fork_checkpoint as fork
from rfc_catalog_query import verify_consistency,consistency_path
from rfc_interval_store import Records
from source_public_sample import load


def main(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log if a.ct else None)
    ids=json.loads((a.images/"images.json").read_bytes())
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert sample.base==0 and mapper.hex()==ids["policy"]
    image=bytes.fromhex(ids["wrapper"])
    source_id=ids["source"]
    models={m:svc.Archive(m,mapper,Random(0x4e504c47),raw_view=(sample.tree,Records(0,sample.rows))) for m in a.modes}
    priors={m:fork.Prefix(svc.genesis(m),0,fork.EMPTY_CHAIN) for m in a.modes}
    proofs={}
    tapes={m:[] for m in a.modes}
    all_labels=[]
    base=0
    chain=fork.EMPTY_CHAIN
    report=dict(corpus=sha256(data).hexdigest(),images=ids,stride=a.stride,checkpoints=[])
    a.output.mkdir(parents=True,exist_ok=True)
    with policy(a.reader,a.wasm,mapper) as project:
        for epoch,stop in enumerate(a.cuts,1):
            assert base<stop<=sample.end
            raw=sample.slice(base,stop)
            labels=[]
            for i in range(0,len(raw),256):
                labels.extend(project(raw[i:i+256]))
            all_labels.extend(labels)
            manifest,rows=cm.make(mapper,base,raw,labels)
            public=manifest.statement()
            chain=fork.append(chain,public)
            source_dir=a.sources/str(epoch)
            source=source_dir/"source.receipt"
            actual=verified_journal(a.host,source_id,source)
            assert actual==fork.source_journal(mapper,stop,epoch,chain)
            source_info=json.loads((source_dir/"step.json").read_bytes())
            assert source_info["base"]==base and source_info["count"]==stop-base
            entry=dict(base=base,stop=stop,source=source_info,directories={})
            for mode,model in models.items():
                delta,_=model.ingest(manifest,rows,public,stride=a.stride)
                tapes[mode].append(delta)
                if a.final_only and epoch!=len(a.cuts):
                    continue
                end=fork.Prefix(model.state,epoch,chain)
                expected=fork.root(image,mapper,mode,end)
                path=a.output/f"{mode}-{epoch}.input"
                path.write_bytes(fork.tape(image,mode,priors[mode],tapes[mode]))
                parents=[source]+([proofs[mode]] if mode in proofs else [])
                receipt=a.output/f"{mode}-{epoch}.receipt"
                stats=prove(a.host,a.images/"checkpoint_fork_root.bin",ids["wrapper"],path,receipt,expected,parents)
                assert fork.certified(a.host,ids["wrapper"],receipt,mapper,mode)==end
                rejected(fork.certified,a.host,ids["wrapper"],receipt,mapper,4 if mode!=4 else 5)
                if a.reject:
                    other_chain=bytearray(priors[mode].chain)
                    other_chain[0]^=1
                    bad=a.output/f"{mode}-{epoch}.wrong"
                    bad.write_bytes(fork.tape(image,mode,fork.Prefix(priors[mode].state,priors[mode].epoch,bytes(other_chain)),
                                              tapes[mode]))
                    failure=subprocess.run([a.host,"execute",a.images/"checkpoint_fork_root.bin",bad,bad.with_suffix(".result"),
                                            *parents],capture_output=True)
                    assert failure.returncode!=0
                reads=positions=extensions=0
                keys=sorted({k for row in all_labels for k in row}|{b"forked-source.absent."})
                for pin in range(stop+1):
                    pin_root=sample.tree.at(pin).root
                    verify_consistency(pin,sample.end,pin_root,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),pin))
                    for j in range(pin):
                        payload,proof=model.position(pin,j)
                        assert svc.read_position(pin,pin_root,j,payload,proof)==sample.rows[j]
                        positions+=1
                    for j in range(pin+1):
                        verify_consistency(j,pin,sample.tree.at(j).root,pin_root,model.extension(j,pin))
                        extensions+=1
                    for key in keys:
                        for lo,hi in {(0,pin),(pin//2,pin),(pin,pin)}:
                            truth=tuple((j,sample.rows[j]) for j in range(lo,hi) if key in all_labels[j])
                            for latest in (False,True):
                                packet=cold.encode(model,pin,key,lo,hi,latest)
                                assert cold.read(model.p,mode,end.state,pin,pin_root,key,lo,hi,latest,packet)==(truth[-1:] if latest else truth)
                                reads+=1
                entry["directories"][mode]=dict(reads=reads,positions=positions,extensions=extensions,
                                                root=end.state.mapping.hex(),**stats)
                print(epoch,mode,reads,stats["seconds"],flush=True)
                proofs[mode],priors[mode],tapes[mode]=receipt,end,[]
            report["checkpoints"].append(entry)
            (a.output/"result.json").write_text(json.dumps(report,indent=2)+"\n")
            base=stop


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","images","sources","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--cuts",required=True,nargs="+",type=int)
    p.add_argument("--modes",nargs="+",type=int,choices=(4,5,6,7,9),default=(7,))
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--stride",type=int)
    p.add_argument("--final-only",action="store_true")
    p.add_argument("--reject",action="store_true")
    main(p.parse_args())
