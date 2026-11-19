"""Execute the byte-identical, audited native benchmark transcripts under a separately built guest."""

import argparse
from collections import Counter,deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


def take(f,n):
    data=f.read(n)
    assert len(data)==n
    return data


def main(a):
    report=json.loads((a.work/"native.json").read_bytes())
    path=a.work/"workload.bin"
    assert sha256(path.read_bytes()).hexdigest()==report["workload"]
    ids=json.loads((a.images/"images.json").read_bytes())
    def run(tape,source,expected,mutate=False):
        with TemporaryDirectory() as folder:
            input_path,out=Path(folder)/"input",Path(folder)/"journal"
            input_path.write_bytes(tape)
            result=subprocess.run([a.host,"execute",a.images/"checkpoint_work.bin",input_path,out],
                                  text=True,capture_output=True)
            if mutate:
                assert result.returncode!=0,"accepted damaged transition tape"
                return 0
            if result.returncode:
                raise RuntimeError(result.stderr[-1600:])
            assert out.read_bytes()==b"CPWORK01"+source+expected
            return int(re.search(r"user_cycles=(\d+)",result.stdout)[1])
    totals=Counter()
    samples=Counter()
    pending=deque()
    last={}
    def drain():
        m,job=pending.popleft()
        totals[m]+=job.result()
        samples[m]+=1
    with path.open("rb") as f, ThreadPoolExecutor(max_workers=a.workers) as pool:
        assert take(f,8)==b"CPNAT001"
        count=int.from_bytes(take(f,4),"little")
        assert count==report["batches"]
        for j in range(count):
            source=take(f,124)
            assert source[8:40].hex()==ids["policy"]
            for _ in range(take(f,1)[0]):
                mode=take(f,1)[0]
                tape=take(f,int.from_bytes(take(f,4),"little"))
                expected=take(f,185)
                assert expected[40]==mode and expected[:8]==b"CPSTEP01" and (mode not in last or last[mode]==expected[41:113])
                last[mode]=expected[113:]
                if j==0:
                    run(tape+b"\0",source,expected,True)
                    wrong=bytearray(tape)
                    wrong[9+8] ^= 1
                    run(wrong,source,expected,True)
                pending.append((mode,pool.submit(run,tape,source,expected)))
                if len(pending)>=3*a.workers:
                    drain()
        assert not f.read(1)
        while pending:
            drain()
    info=dict(corpus=report["corpus"],workload=report["workload"],from_raw=report["start"],to_raw=report["end"],
              guest=ids["work"],cycles=dict(totals),cases=dict(samples))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(info,indent=2)+"\n")
    print(dict(totals),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for n in ("host","images","work","output"):
        p.add_argument(n,type=Path)
    p.add_argument("--workers",type=int,default=2)
    main(p.parse_args())
