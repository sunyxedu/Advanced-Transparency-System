"""Independent stateful source encodings, past root pins and altered external permutations."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
from check_extension_crossover import brotli_bytes
import external_prefix_caps as caps
import shared_window_genesis as old
import shared_window_genesis_head as signed
import checkpoint_manifest as manifest
from native_reorder_tape import Sender,Receiver
from lattice_reorder_control import LIB
from temporal_replay_reader import read
import zstandard


def rejects(f):
    try:f()
    except (ValueError,AssertionError):return True
    raise AssertionError('changed evidence was accepted')


def permutations():
    values=[bytes([i])+sha256(bytes([i])).digest() for i in (5,3,9,2,7,1,6,0,8,4)]
    reports={}
    options=('private','sha','cached','partition')+(('lattice',) if LIB.exists() else ())
    for mode in options:
        b=2 if mode!='partition' else 16;p=Sender(lambda v:v[0])
        for v in values:p.observe(v)
        fixed=lambda v:v[0]
        def wire(corrupt):
            return p.encode(mode,b,lambda v:v[:1]+bytes([v[1]^int(corrupt and v[0]==6)])+v[2:],fixed)
        def check(data,original=values,limit=10):
            r=Receiver(BytesIO(data),lambda v:v[0],lambda v:v,mode,b,10,40,limit,fixed)
            for v in original:r.observe(v)
            result=list(r.ordered());r.finish()
            return result
        data,cost=wire(False);assert check(data)==sorted(values)
        # Use a changed source byte, including if its position is legitimately cached rather than transmitted.
        if mode=='cached':
            # An item actually present on the remote side has to bind the original value.
            rejected=0
            for v in values:
                altered=[w[:1]+bytes([w[1]^1])+w[2:] if v==w else w for w in values]
                try:out=check(data,altered)
                except ValueError:rejected+=1
                else:assert out==sorted(altered)
            assert rejected==len(values)-cost['cached']
            if cost['cached']>0:rejects(lambda:check(data,limit=cost['cached']-1))
        else:
            changed,_=wire(True);rejects(lambda:check(changed))
        rejects(lambda:check(data+b'z'))
        reports[mode]=cost
    one=Sender(lambda x:x)
    for value in values:one.observe(value)
    rejects(lambda:one.encode('sha',1,lambda x:x))
    data,fee=one.encode('cached',1,lambda x:x)
    r=Receiver(BytesIO(data),lambda x:x,lambda x:x,'cached',1,len(values),40,fee['cached'])
    for v in values:r.observe(v)
    assert list(r.ordered())==sorted(values);r.finish()
    return reports


def stateful(root):
    s=obtain('sabre',464);src=Path('tmp/full-vm-prefix-2026-11-21')
    wf=src/'counter.wasm';digest=sha256(wf.read_bytes()).digest()
    meta=json.loads((src/'frames-counter/frames.json').read_bytes())
    assert meta['policy']==digest.hex()
    baseline=json.loads(Path('tmp/scoped-vm-source-2026-11-22/service/counter/baseline.json').read_bytes())
    initial=bytes.fromhex(meta['frames'][0]['before'])[40:]
    trust=replace(s.trust,policy=digest,initial=initial,raw_image=bytes.fromhex(baseline['source_image']))
    calendar=[1,3,8];n=8;raw=s.raw[:n];values=[TreeHash.leaf(v) for v in raw]
    with policy(s.reader,wf,digest) as run:labels=run(raw)
    bi=old.BinaryIndex();bg=old.GroupIndex(trust.rules());heads={'ordinary':[bi.root],'grouped':[bg.root]}
    start=0
    for i,e in enumerate(calendar):
        m,groups=manifest.from_leaves(digest,start,values[start:e],labels[start:e])
        assert m.statement()==(src/'frames-counter'/str(i)/'source.journal').read_bytes()
        bi.frame(start,e,raw,values,lambda _:labels[start:e],set(),{},transport_batch=n)
        bg.append(groups);heads['ordinary'].append(bi.root);heads['grouped'].append(bg.root);start=e
    evidence=signed.prove(trust.origin,s.signature,s.tree,n,s.notes)
    results={};families=0
    with TemporaryDirectory() as td:
        td=Path(td);f=td/'wire';aux=td/'reorder'
        for kind,roots in heads.items():
            names=sorted(set(k for group in labels for k in group));absent=b'never-returned'
            q=[[j,h,s.tree.at(h).root,k,l,h,last,roots[j]] for j,end in enumerate([0,*calendar])
               for h in {end,end//2} for l in {0,h//2,h} for k in names[:1]+[absent] for last in (False,True)]
            expected=[]
            for _,_,_,k,l,h,last,_ in q:
                seq=tuple((p,raw[p]) for p in range(l,h) if k in labels[p]);expected.append(seq[-1:] if last else seq)
            for layout in (0,1,2):
                for enc in ('none','br','zstd'):
                    fetch=layout==0
                    payload=caps.encode([evidence,old.record_tape(raw,layout),wf.read_bytes() if fetch else None])
                    f.write_bytes((b'GRB'+bytes([layout])+brotli_bytes(payload,compress=True)) if enc=='br' else
                                  old.TAG+bytes([layout+4*(enc=='zstd')])+(zstandard.ZstdCompressor().compress(payload) if enc=='zstd' else payload))
                    got,cost=read(trust,kind,calendar,q,f,s.reader,None if fetch else wf,s.notes,conditioned=True,residual_limit=0)
                    assert got==expected;families+=1
            for mode in ('sha','private','cached')+(('lattice',) if LIB.exists() else ()):
                for build in (True,False):
                    ans,cost=read(trust,kind,calendar,q,f,s.reader,wf,s.notes,conditioned=True,remote=(aux,mode,2,build))
                    assert ans==expected
            bad=[r.copy() for r in q];bad[-1][-1]=bytes(32)
            rejects(lambda:read(trust,kind,calendar,bad,f,s.reader,wf,s.notes,conditioned=True))
            bad=[r.copy() for r in q];bad[-1][2]=bytes(32)
            rejects(lambda:read(trust,kind,calendar,bad,f,s.reader,wf,s.notes,conditioned=True))
            changed=list(raw);changed[0]=changed[0]+b'x'
            f.write_bytes(old.TAG+bytes([1])+caps.encode([evidence,old.record_tape(changed,1),None]))
            rejects(lambda:read(trust,kind,calendar,q,f,s.reader,wf,s.notes,conditioned=True))
            results[kind]=dict(requests=len(q),outputs=sum(map(len,expected)),native_roots=[v.hex() for v in roots])
    return dict(registered_policy=digest.hex(),original_source_frames=3,counts=results,encodings=families,
                external_signed_size=baseline['signed_size'],native_pins_reconstructed_from_raw=True)


if __name__=='__main__':
    home=Path('tmp/temporal-native-source-2026-11-22')
    result=dict(permutations=permutations(),counter=stateful(home))
    (home/'edge-tests.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['counter']['encodings'])
