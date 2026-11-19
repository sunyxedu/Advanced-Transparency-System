"""Draw four reproducible disjoint intervals of one independently authenticated public log."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from time import sleep

import ct_public_interval
from ct_public_prefix import LOGS
from source_public_sample import load,starts


GO_ID=sha256(b"sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8").digest()


def main(a):
    a.output.mkdir(parents=True,exist_ok=True)
    if a.log=="go":
        assert a.go_verifier and a.signed_prefix
        previous=a.signed_prefix.read_bytes()
        subprocess.run([a.go_verifier,"verify-prefix"],input=previous,capture_output=True,check=True)
        head=b64decode(json.loads(previous)["SignedHead"],validate=True)
        size=int(head.splitlines()[1])
        identity=GO_ID
    else:
        log=LOGS[a.log]
        size,identity=log.size,b64decode(log.log_id,validate=True)
    for i,base in enumerate(starts(size,identity,a.count)):
        path=a.output/f"{a.log}-{i}.json"
        if not path.exists():
            if a.log=="go":
                for attempt in range(4):
                    p=subprocess.run([a.go_verifier,"fetch-interval",str(base),str(a.count)],input=head,capture_output=True)
                    if p.returncode==0:
                        break
                    if attempt==3:
                        raise RuntimeError(p.stderr.decode()[-1200:])
                    sleep(2**attempt)
                sample=load(p.stdout,a.go_verifier)
                assert (sample.base,sample.end)==(base,base+a.count)
                temporary=path.with_suffix(".partial")
                temporary.write_bytes(p.stdout)
                temporary.replace(path)
            else:
                ct_public_interval.fetch(path,base,a.count,log)
        data=path.read_bytes()
        if a.log=="go":
            assert b64decode(json.loads(data)["SignedHead"],validate=True)==head
        sample=load(data,a.go_verifier,None if a.log=="go" else a.log)
        assert sample.base==base and sample.end==base+a.count
        print(a.log,i,base,sample.tree.at(sample.end).root.hex(),sha256(data).hexdigest(),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("output",type=Path)
    p.add_argument("--log",choices=("go",*LOGS),required=True)
    p.add_argument("--count",type=int,default=512)
    p.add_argument("--go-verifier",type=Path)
    p.add_argument("--signed-prefix",type=Path)
    main(p.parse_args())
