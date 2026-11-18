"""Build and verify a reusable static path receipt and a nested positional read."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from build_recursion import compile_layer
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from local_position_tape import Archive


def check(a):
    output = a.output.resolve()
    output.mkdir(parents=True,exist_ok=True)
    shared = ((a.rustc.resolve(),a.host.resolve()),a.target.resolve(),output,
              "e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36")
    jump = compile_layer("step","","POSITION_TEST",*shared,binary="position_jump")
    reader = compile_layer("step",jump,"POSITION_JUMP_ID",*shared,binary="position_read")
    tape = Archive()
    values = [sha256(b"example"+i.to_bytes(2,"big")).digest() for i in range(132)]
    for v in values:
        tape.append(v)
    def call(*args):
        return subprocess.run([a.host,*args],check=True,capture_output=True,text=True).stdout.strip()
    claims = []
    for index in (20,21):
        op,(claim,upper) = tape.open(index,2)
        claims.append(claim.encode())
        prefix = b"LPREAD01"+tape.state.encode()+index.to_bytes(4,"big")+values[index]
        (output/f"read-{index}.input").write_bytes(prefix+op.encode())
        (output/f"read-{index}.expected").write_bytes(prefix)
        (output/"jump.input").write_bytes(claim.encode()+b"".join(upper))
    assert claims[0] == claims[1]
    proof = output/"jump.receipt"
    jump_log = call("prove",output/"position_jump.bin",output/"jump.input",proof,"succinct")
    call("verify",jump,proof,output/"jump.journal")
    assert (output/"jump.journal").read_bytes()==claims[0]
    for index in (20,21):
        data = output/f"read-{index}.input"
        journal = output/f"read-{index}.journal"
        call("execute",output/"position_read.bin",data,journal,proof)
        assert journal.read_bytes()==(output/f"read-{index}.expected").read_bytes()
    read_log=call("prove",output/"position_read.bin",data,output/"read.receipt","succinct",proof)
    call("verify",reader,output/"read.receipt",output/"read.detached")
    assert (output/"read.detached").read_bytes()==(output/"read-21.expected").read_bytes()
    return dict(jump=jump,reader=reader,positions=[20,21],jump_result=jump_log,read_result=read_log)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("rustc","host","target","output"):
        p.add_argument(field,type=Path)
    args=p.parse_args()
    result=check(args)
    (args.output/"position-results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
