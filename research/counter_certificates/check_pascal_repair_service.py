"""Compare the probe-optimal suffix of Gaussian-binomial archive cells to the exact same original repair problem."""

import json
from hashlib import sha256
from pathlib import Path
from random import Random

import external_prefix_caps as caps
from check_public_repair_service import family
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from ct_cold_disclosure import TreeHash
import licensed_record_projection as licensed
from licensed_projection_receiver import get_journal
from pascal_source_sheets import Archive,Blobs,Projection,CoordinateSystem,pascal
from prefix_moment_archive import ROOT,P,transform
from public_repair_service import wire,sheet_wire,original_replay,source_projection
from shared_window_service import read_questions
import shared_window_codec as codec
from universal_row_repair import decoded_bytes,decoded_raw,encode_names,symbols
from array import array


def math():
    rng=Random(1729);count=0;decoded=0
    for n in range(1,33):
        values=array('Q',(rng.randrange(P) for _ in range(n)));src=Archive(values);assert pascal(src.values,inverse=True)==values
        for cut in range(1,n+1):
            coords=CoordinateSystem(cut,True)
            for r in {1,cut,cut+2}:
                actual=coords.moments(src.prefix(cut,r),r)
                expect=transform(coords.block(values[:cut],0),0,0,r,direct=True)
                assert actual==list(expect);count+=1
        data=[rng.randbytes(rng.randrange(17)) for i in values];b=Blobs(data)
        raw=[rng.randbytes(32) for i in values];raw[-1]=bytes([255])*32;h=Projection(raw,[[]]*n)
        for s in range(min(n,4)+1):
            e=min(2,n-s);ids=rng.sample(range(n),e+s);guess=data.copy();leaves=raw.copy()
            for j,i in enumerate(ids):guess[i]=rng.randbytes(13);leaves[i]=None if j<e else rng.randbytes(32)
            t=sum(len(symbols(data[i])) for i in ids)
            z=b.sheet(n,location=e+2*s,lanes=5,payload=t)
            assert decoded_bytes(guess,ids[:e],s,z['tags'],z['payload'],qpascal=True)[0]==data
            z=h.publish(n,erasures=e,errors=s,lanes=1,payload=0,raw=e,raw_errors=s)
            assert decoded_raw(leaves,z['raw'],s,qpascal=True)==raw;decoded+=1
    return dict(converted_prefixes=count,error_erasure_cases=decoded)


def run(case,n):
    s=obtain(case,n);leaves=[TreeHash.leaf(v) for v in s.raw]
    raw_archive=Blobs(s.raw);semantic=Projection(leaves,s.labels)
    out={}
    for kind in ('ordinary','grouped'):
        home=ROOT/(case+str(n))/kind
        q=read_questions(codec.decode((home/'request').read_bytes()));suite=licensed.Workload(s,q)
        old=json.loads((home/'checked.json').read_bytes())
        assert old['radius']==0
        meshes=family(n,suite.output);cert=s.receipts[kind].read_bytes()
        journal=get_journal(case,kind,kind,cert)
        for mode in ('raw','semantic'):
            if mode=='raw':obj=raw_archive.sheet(n,location=2,lanes=1,payload=old['observed_max_payload']['raw'])
            else:obj=semantic.publish(n,erasures=2,errors=0,lanes=1,payload=old['observed_max_payload']['semantic'],raw=2)
            sheet=sheet_wire(n,obj)
            envelope=wire([b'HRpull01',mode,kind,cert if mode=='semantic' else b'',suite.evidence,suite.ends,sheet])
            (home/(mode+'.qpascal')).write_bytes(envelope)
            gold=wanted(s,q)
            for lost in meshes:
                keep={i:v for i,v in enumerate(s.raw) if i not in lost}
                if mode=='raw':
                    ans,stats=original_replay(kind,s.trust,suite.evidence,suite.ends,q,[keep.get(i,b'') for i in range(n)],
                        lost,0,sheet,s.reader,s.wasm,s.notes)
                else:
                    guessed=licensed.predictions(s.reader,s.wasm,s.trust.policy,sorted(keep),keep,True)
                    ans,stats=source_projection(kind,s.trust,kind,journal,suite.evidence,suite.ends,q,keep,
                              [guessed.get(i,set()) for i in range(n)],lost,0,sheet,s.notes)
                assert list(ans)==gold
            out[kind+'/'+mode]=dict(readers=len(meshes),public_bytes=len(envelope),repair_bytes=len(sheet),
                     common_sha256=sha256(envelope).hexdigest(),target=sha256(caps.encode(gold)).hexdigest())
    return out


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre','math'))
    a=p.parse_args();z=math() if a.case=='math' else run(a.case,144 if a.case=='go' else 464)
    (ROOT/('qpascal-'+a.case+'.json')).write_text(json.dumps(z,indent=2,sort_keys=True)+'\n');print(z)
