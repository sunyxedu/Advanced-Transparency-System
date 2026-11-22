"""Exercise malformed geometry and authenticated-parent swaps against the actual immutable source guest."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from pascal_source_native import material


def run(case,end,out,old,root):
    s,_,layout,parent,_,bh,private,_=material(case,end,root,old)
    guest=out/"pascal_source.bin"
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve()));env.pop("RISC0_DEV_MODE",None)
    start=8+1+32+4+len(bh)
    end_bits=start+(2*layout.count-1+7)//8
    assert layout.count>=2 and (2*layout.count-1)%8
    def at(i,byte):return private[:i]+bytes([byte])+private[i+1:]
    swapped=private[:end_bits]+private[end_bits+32:end_bits+64]+private[end_bits:end_bits+32]+private[end_bits+64:]
    wrong=old/("sabre464" if case=="go" else "go144")/"receipt"
    cases=(("postfix-underflow",at(start,private[start]|128),parent),("nonzero-unused-shape-bit",at(end_bits-1,private[end_bits-1]|1),parent),
           ("reordered-genuine-leaf-hashes",swapped,parent),("omitted-leaf",private[:-32],parent),
           ("unsupported-layout",at(8,2),parent),("surplus-input",private+b"x",parent),
           ("different-valid-flat-source",private,wrong))
    results={}
    with TemporaryDirectory() as tmp:
        where=Path(tmp)
        for label,data,cert in cases:
            (where/"input").write_bytes(data)
            response=subprocess.run([s.host,"execute",guest,where/"input",where/"journal",cert],env=env,capture_output=True)
            assert response.returncode!=0,label
            results[label]=True
    return results


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("case",choices=("go","sabre"));p.add_argument("end",type=int)
    p.add_argument("--out",type=Path,default=Path("tmp/pascal-source-2026-11-22"));p.add_argument("--root",type=Path,default=Path("tmp"))
    p.add_argument("--original",type=Path,default=Path("tmp/flat-sorted-source-2026-11-22"));a=p.parse_args()
    print(json.dumps(run(a.case,a.end,a.out,a.original,a.root),sort_keys=True))
