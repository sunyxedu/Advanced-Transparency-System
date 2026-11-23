"""Check reversible Go-field transport and exact token-ownership Lagrangian choices on small inputs."""

from base64 import b64encode
from hashlib import sha256
from itertools import product
import json
from random import Random

from check_optional_byte_budget import Costs
from go_checksum_transport import FULL,candidates,restore,version_field,version_back
import shared_window_genesis as genesis


def check():
    rng=Random(24731);models=0
    tokens=[b'h1:'+b64encode(sha256(bytes([i])).digest()) for i in range(15)]
    nonempty=0
    for _ in range(20):
        raw=[];plans=[]
        for i in range(7):
            fields=rng.sample(tokens,rng.randint(1,4));r=b'|'.join(fields);a=0;plan=[]
            for f in fields:plan.append((a,a+len(f),0));a+=len(f)+1
            raw.append(r);plans.append(plan)
        c=Costs(raw,plans,{0})
        for penalty in (0,3,6,30):
            selected=c.lprice(penalty)
            nonempty+=bool(selected)
            def value(ids):return -c.estimate(ids)*c.scale+penalty*sum(c.work[i] for i in ids)
            values=[]
            for mask in product((0,1),repeat=6):
                ids={i+1 for i,b in enumerate(mask) if b};values.append((value(ids),ids))
            best=min(v for v,_ in values);largest=set.union(*(s for v,s in values if v==best))
            assert selected==largest and value(selected)==best;models+=1
    rows=[]
    for i in range(9):
        p=f'example.org/pkg/{i%3}'.encode();v=f'v1.4.{i}'.encode();a=sha256(v).digest();b=sha256(p).digest()
        rows.append(p+b' '+v+b' h1:'+b64encode(a)+b'\n'+p+b' '+v+b'/go.mod h1:'+b64encode(b)+b'\n')
    checked=0
    for size in (1,4,9):
        for k in range(3):
            orig=[b'RGfull01',[b'public signed source'],[size],k,genesis.record_tape(rows[:size],k)]
            outputs=list(candidates(orig));assert outputs
            for offered in outputs:
                assert offered[0]==FULL and restore(offered)==orig
                assert restore(offered,raw_rows=True,expected_dates=[size])[-1]==rows[:size];checked+=1
            try:restore(outputs[0],expected_dates=[size+1])
            except ValueError:pass
            else:raise AssertionError('accepted a different original application calendar')
    bad=[b'RGfull01',[],[1],1,genesis.record_tape([b'not a Go checksum record'],1)]
    assert not list(candidates(bad))
    versions=[b'v0.0.0-20190801102259-aabbccddeeff',b'v1.1.1',b'v2.0.0-19991231235959-00ff11ee22dd+incompatible',
              b'v0.0.0-20240230011213-0f0f1a1a0000']*3
    for variant in range(3):assert version_back(version_field(versions,variant),len(versions))==versions
    assert 0<nonempty<models
    return dict(checked_weighted_closures=models,nonempty_optima=nonempty,verified_checksum_layouts=checked)


if __name__=='__main__':print(json.dumps(check()))
