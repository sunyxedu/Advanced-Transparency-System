"""Compare cached conservation seals with independent integer exponents at every selected cut."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_static_rsa_vector import read
import external_prefix_caps as caps
from lifetime_quotients import Anchor,Batch,Life,Profile,direct,product


def check(p):
    rng=Random(47)
    rows=[]
    for j in range(55):
        start = j//2
        end = rng.randrange(start,43) if j%4 else None
        rows.append(Life(start,end,p.representative(b"public test token"+j.to_bytes(2,"big"))))
    total=0
    spectra=[]
    for times in ((0,),(0,1,2,3,7,8,13,19,34,48), tuple(range(44))):
        anchors,live=[],[]
        for t in times:
            made=product(r.factor for r in rows if r.born<=t)
            spent=product(r.factor for r in rows if r.spent is not None and r.spent<=t)
            current=[r.factor for r in rows if r.born<=t and (r.spent is None or t<r.spent)]
            assert product(current)*spent == made
            public=sha256(b"arbitrary input checkpoint"+t.to_bytes(4,"big")).digest()
            anchors.append(Anchor(t,public,p.be.wire(pow(p.be.base,made,p.be.modulus)),
                                  p.be.wire(pow(p.be.base,spent,p.be.modulus))))
            live.append(current)
        worker=Batch(p,anchors,rows)
        proofs=worker.prepare()
        for anchor,actual,subset in zip(anchors,proofs,live,strict=True):
            native=direct(p,anchor,subset)
            assert native==actual
            assert p.verify(anchor,actual)==p.be.wire(pow(p.be.base,product(subset),p.be.modulus))
            total+=1
        spectra.append(dict(cuts=len(times),interval_entries=worker.attachments,live_scans=sum(map(len,live)),work=worker.work))
    changed=caps.decode(proofs[-1]);changed[3]=bytes(len(changed[3]))
    try:
        p.verify(anchors[-1],caps.encode(changed))
    except ValueError:
        pass
    else:
        raise AssertionError("accepted a changed conservation residue")
    return dict(original_cuts=total,rows=len(rows),spectra=spectra,setup=p.be.identity.hex())


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("parameters",type=Path)
    args=parser.parse_args()
    print(json.dumps(check(Profile(read(args.parameters),b"closed temporal batch")),indent=2))
