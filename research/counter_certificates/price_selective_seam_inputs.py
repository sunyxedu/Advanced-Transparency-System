"""Sensitivity to real raw/state disclosure costs under an explicitly priced optional seam primitive."""

from base64 import b64decode
import json
from pathlib import Path

from selective_seam_frontier import Laminar


def spans(targets):
    out=[]
    for x in sorted(targets):
        if out and out[-1][1]==x:
            out[-1]=(out[-1][0],x+1)
        else:
            out.append((x,x+1))
    return out


def serial(model,targets):
    total=prev=0
    for a,b in spans(targets):
        best={(prev,True):0}
        for i in range(prev,a):
            for full in (True,False):
                if (i,full) not in best:
                    continue
                v=best[i,full]
                price=v+model.raw[i]+(0 if full else model.state[i])
                best[i+1,True]=min(best.get((i+1,True),price),price)
                for (x,y),w in model.seams.items():
                    if x==i and y<=a:
                        best[y,False]=min(best.get((y,False),v+w),v+w)
        total+=min(v+(0 if f else model.state[a]) for (p,f),v in best.items() if p==a)+sum(model.raw[a:b])
        prev=b
    return total


def absolute(raw,state,targets,fee):
    total=prev=0
    for a,b in spans(targets):
        choices=[sum(raw[prev:a])]
        choices.extend(fee+state[c]+sum(raw[c:a]) for c in range(prev+1,a+1))
        total+=min(choices)+sum(raw[a:b])
        prev=b
    return total


def load(root,case):
    d=root/case
    trace=json.loads((d/'generated.json').read_text())
    checked=json.loads((d/'verify-8.json').read_text())
    assert checked['seams_valid'] and trace['labels']==checked['labels']
    bodies=[b64decode(v) for v in json.loads((d/'rows.json').read_text())]
    ends=[0,*[r['position'] for r in trace['regions']],len(bodies)]
    assert len(ends)==9
    state=[0,*[(d/f'seam-{p}').stat().st_size for p in ends[1:-1]],0]
    assert state[:-1]==checked['patch_bytes']
    raw=[sum(map(len,bodies[a:b])) for a,b in zip(ends,ends[1:])]
    n=len(raw)
    out={}
    for fee in (32,223198):
        library={(a,a+width):fee for width in (1,2,4,8) for a in range(0,n,width)}
        model=Laminar(raw,state,library)
        candidates=[]
        examples=[]
        for mask in range(1,1<<n):
            target=tuple(i for i in range(n) if mask>>i&1)
            p=model.plan(target)
            assert model.price(p.witness(),target)==p.cost
            row=dict(selected=list(target),branch=p.cost,serial=serial(model,target),
                     absolute=absolute(raw,state,target,fee),genesis=sum(raw[:target[-1]+1]))
            assert row['branch']<=row['serial']<=row['genesis']
            candidates.append(row)
            if mask in (1<<7,1|(1<<4),1|(1<<7),(1<<2)|(1<<6)|(1<<7),255):
                examples.append(dict(**row,operations=p.witness()))
        out[str(fee)]=dict(requests=len(candidates),strictly_better_than_serial=sum(r['branch']<r['serial'] for r in candidates),
                           strictly_better_than_genesis=sum(r['branch']<r['genesis'] for r in candidates),
                           largest_serial_gap=max(r['serial']-r['branch'] for r in candidates),examples=examples)
    return dict(raw_positions=ends,literal_bytes=raw,restore_patch_bytes=state[:-1],
                captured_native_labels=trace['labels'],tariff_sensitivity=out)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,default=Path('tmp/exact-wasm-transitions-2026-11-22'))
    args=p.parse_args()
    print(json.dumps({c:load(args.source,c) for c in ('go','sabre','counter')},sort_keys=True))
