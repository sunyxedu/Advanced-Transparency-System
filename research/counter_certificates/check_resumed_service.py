"""Release and query an authenticated prefix before supplying the next source batch to the machine."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import mkdtemp

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as svc
import compact_checkpoint_query as cold
import resume_checkpoint as linked
from rfc_interval_store import Records
from source_key_classes import partition,source_input
from source_public_sample import load


def main(a):
    data=a.corpus.read_bytes()
    corpus=load(data,a.verifier,a.ct_log if a.ct else None)
    assert corpus.base==0 and 0<a.cuts[0] and a.cuts[-1]<=corpus.end
    assert all(x<y for x,y in zip(a.cuts,a.cuts[1:]))
    work=json.loads((a.work_images/"images.json").read_bytes())
    source_id=(a.mapper/"source.id").read_text().strip()
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert work["policy"]==mapper.hex()
    a.output.mkdir(parents=True,exist_ok=True)
    source_dir=a.sources or Path(mkdtemp(dir=a.output,prefix="source-run-"))
    process=log=None
    if a.sources:
        assert a.prove
        paths=[source_dir/str(i) for i in range(len(a.cuts))]
        check=subprocess.run([a.resume_host,"verify",source_id,*paths],capture_output=True,text=True,check=True)
        assert json.loads(check.stdout)["covered"]==a.cuts[-1]
    else:
        log=(source_dir/"host.log").open("w")
        process=subprocess.Popen([a.resume_host,"prove-composite" if a.prove else "execute",
                                  a.mapper/"checkpoint-resume.compact.bin",source_dir],
                                 stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,stderr=log)
    archive=svc.Archive(a.mode,mapper,Random(0x4e504c47),raw_view=(corpus.tree,Records(0,corpus.rows)))
    anchor=linked.Endpoint(archive.state,bytes.fromhex(source_id))
    outputs=[]
    previous=None
    pairs=[]
    all_labels=[]
    try:
        with policy(a.reader,a.wasm,mapper) as project:
            for index,stop in enumerate(a.cuts):
                base=anchor.state.size
                raw=corpus.slice(base,stop)
                labels=[]
                for i in range(0,len(raw),256):
                    labels.extend(project(raw[i:i+256]))
                all_labels.extend(labels)
                m,rows=cm.make(mapper,base,raw,labels)
                public=m.statement()
                if process:
                    tape=source_dir/f"block-{index}.input"
                    want=source_dir/f"block-{index}.expected"
                    tape.write_bytes(source_input(base,raw,partition(labels)))
                    want.write_bytes(public)
                    process.stdin.write(json.dumps([str(tape.resolve()),str(want.resolve())])+"\n")
                    process.stdin.flush()
                    line=process.stdout.readline()
                    if not line:
                        raise RuntimeError((source_dir/"host.log").read_text()[-2200:])
                    runtime=json.loads(line)
                step=source_dir/str(index)
                info=json.loads((step/"step.json").read_bytes())
                if process:
                    assert runtime==info
                assert (step/"journal").read_bytes()==public and (step/"pre").read_bytes()==anchor.machine
                assert (info["base"],info["count"])==(base,stop-base)
                directory,transition=archive.ingest(m,rows,public)
                endpoint=linked.Endpoint(archive.state,(step/"post").read_bytes())
                metrics={}
                if a.prove and not a.source_only:
                    path=a.output/f"paired-{a.mode}-{index}.input"
                    path.write_bytes(directory)
                    proof=a.output/f"paired-{a.mode}-{index}.receipt"
                    metrics=prove(a.host,a.work_images/"checkpoint_work.bin",work["work"],path,proof,b"CPWORK01"+public+transition,[])
                    pairs.append((step,proof))
                    assert linked.certified_pairs(a.resume_host,source_id,a.host,work["work"],mapper,a.mode,pairs)==endpoint
                    previous=proof
                    if a.reject:
                        wrong_mode=4 if a.mode!=4 else 5
                        rejected(linked.certified_pairs,a.resume_host,source_id,a.host,work["work"],mapper,wrong_mode,pairs)
                reads=0
                if not a.source_only:
                    keys=sorted({k for group in all_labels for k in group}|{b"warm-history.absent."})
                    for pin in range(stop+1):
                        for key in keys:
                            for lo,hi in {(0,pin),(pin//2,pin),(pin,pin)}:
                                truth=tuple((j,corpus.rows[j]) for j in range(lo,hi) if key in all_labels[j])
                                for latest in (False,True):
                                    packet=cold.encode(archive,pin,key,lo,hi,latest)
                                    result=cold.read(archive.p,a.mode,endpoint.state,pin,corpus.tree.at(pin).root,key,lo,hi,latest,packet)
                                    assert result==(truth[-1:] if latest else truth)
                                    reads+=1
                outputs.append(dict(source=info,directory=metrics,original_reads=reads,mode=a.mode,receipt=str(previous) if previous else None))
                report=dict(corpus=sha256(data).hexdigest(),source_image=source_id,work_image=work["work"],source_directory=str(source_dir.resolve()),
                            source_receipts=a.prove,from_genesis_proof=a.prove and not a.source_only,
                            directory_proof_format="detached source/transition pairs" if not a.source_only else None,steps=outputs)
                (a.output/"result.json").write_text(json.dumps(report,indent=2)+"\n")
                print(base,stop,info["cycles"],info.get("prove_seconds"),metrics.get("seconds"),reads,flush=True)
                anchor=endpoint
    finally:
        if process:
            process.stdin.close()
            code=process.wait()
            log.close()
            if code:
                raise RuntimeError((source_dir/"host.log").read_text()[-2200:])
    if a.prove:
        subprocess.run([a.resume_host,"verify",source_id,*(source_dir/str(i) for i in range(len(a.cuts)))],check=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","resume_host","mapper","work_images","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--cuts",nargs="+",type=int,required=True)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--mode",type=int,choices=(4,5,6,7),default=5)
    p.add_argument("--sources",type=Path)
    p.add_argument("--prove",action="store_true")
    p.add_argument("--reject",action="store_true")
    p.add_argument("--source-only",action="store_true")
    main(p.parse_args())
