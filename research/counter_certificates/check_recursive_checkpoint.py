"""Check recursive checkpoint programs against full source openings, including collisions at nested levels."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess

import cbor2
import balanced_history as balanced
from check_vindex_history import rejected
import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as cold
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
import repeat_directory as repeat
from rfc_interval_store import Records


class Instrumented(balanced.Archive):
    def __init__(self,p,rng):
        super().__init__(p,rng)
        self.counts=Counter()

    def add(self,rows):
        op=super().add(rows)
        def visit(w,depth):
            if not isinstance(w,balanced.PageStep):
                return
            self.counts[(depth,"page")]+=1
            if isinstance(w.change,repeat.Batch) and w.change.directory is not None:
                self.counts[(depth,"secondary")]+=1
                visit(w.change.directory,depth+1)
            for sub in w.calls:
                visit(sub,depth)
        visit(op,0)
        return op


def check(args):
    ids=json.loads((args.images/"images.json").read_bytes())
    policy=bytes.fromhex(ids["policy"])
    names=[]
    i=0
    while len(names)<28:
        k=f"one-tag-{i}.example.".encode()
        if route(k)>>249==11:
            names.append(k)
        i+=1
    names.sort(key=route)
    warm=[f"initial-{i}.example.".encode() for i in range(256)]
    labels=[warm]+[[k] for k in names[:26]+names[:4]]+[[],[names[0],names[1]],[],[names[-1]]]
    raw=[b"|".join(row)+i.to_bytes(4,"big") for i,row in enumerate(labels)]
    tree=Directory(TreeHash,True)
    for value in raw:
        tree.append_leaf(TreeHash.leaf(value))
    args.output.mkdir(exist_ok=True,parents=True)
    program=args.images/"checkpoint_work.bin"
    def execute(tape,label,expected):
        path=args.output/(label+".input")
        journal=args.output/(label+".journal")
        path.write_bytes(tape)
        r=subprocess.run([args.host,"execute",program,path,journal],capture_output=True)
        if expected is None:
            assert r.returncode!=0
        else:
            if r.returncode:
                raise RuntimeError(r.stderr.decode(errors="replace")[-2000:])
            assert journal.read_bytes()==expected
    report={}
    for mode in (9,7,4):
        arc=service.Archive(mode,policy,Random(293),raw_view=(tree,Records(0,raw)))
        if mode==9:
            arc.index=Instrumented(arc.p,Random(293))
        before=reads=inner_reads=0
        for j,stop in enumerate((1,13,29,30,len(raw))):
            m,rows=manifest.make(policy,before,raw[before:stop],labels[before:stop])
            stride=None if j==0 else 1
            tape,step=arc.ingest(m,rows,m.statement(),stride=stride)
            execute(tape,f"{mode}-{j}",b"CPWORK01"+m.statement()+step)
            if mode==9:
                execute(tape+b"\0",f"{mode}-{j}-extra",None)
                execute(tape[:-1],f"{mode}-{j}-short",None)
                if j==2:
                    # This packet contains real repeated-key admissions and authenticated old states.
                    bad=bytearray(tape)
                    bad[-1]^=1
                    execute(bad,"changed-directory-opening",None)
            for k in [*names,warm[0],b"absent."]:
                for limit in {before,stop,(before+stop)//2}:
                    for latest in (False,True):
                        packet=cold.encode(arc,limit,k,0,limit,latest)
                        got=cold.read(arc.p,mode,arc.state,limit,tree.at(limit).root,k,0,limit,latest,packet)
                        expected=tuple((i,raw[i]) for i in range(limit) if k in labels[i])
                        assert got==(expected[-1:] if latest else expected)
                        reads+=1
                        if mode==9:
                            decoded=cbor2.loads(packet)
                            matched=next((f[4] for f in decoded[3][:-1] if len(f[4])==4),None)
                            if matched is not None:
                                inner_reads+=1
                                matched.pop()
                                rejected(cold.read,arc.p,mode,arc.state,limit,tree.at(limit).root,k,0,limit,latest,
                                         cbor2.dumps(decoded,canonical=True))
            before=stop
        info=dict(detached_reads=reads)
        if mode==9:
            assert arc.index.counts[1,"secondary"]>0 and inner_reads>0
            info.update(omitted_secondary_rejections=inner_reads,transitions={f"{d}-{k}":v for (d,k),v in arc.index.counts.items()})
        report[mode]=info
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("host","images","output"):
        p.add_argument(f,type=Path)
    print(json.dumps(check(p.parse_args()),indent=2))
