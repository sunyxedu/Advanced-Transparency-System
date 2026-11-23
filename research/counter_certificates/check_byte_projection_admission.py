"""Check actual byte-class statement soundness, source scope and rejection of forbidden values."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path

from build_byte_row_projection import HOST,SDK,ID,IMAGE,ROOT
import byte_row_projection as body
from check_byte_row_projection import guards
from check_shared_window_genesis import config
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from ct_semantic_index import varint
import external_prefix_caps as caps
from multihead_repair_receiver import transport
from native_reorder_tape import natural,take
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARDS
from row_projection_transport import members
from shared_window_service import read_questions
import shared_window_codec as codec
import shared_window_genesis_head as signed


def native_fixture():
    raw=b'A\nBabc';n=len(raw);plans=[[(2,3,1<<10),(3,5,0)]]
    page=body.prepare([raw],plans,[1]);shape=body.encode_plan(n,plans[0]);bad_shape=body.encode_plan(n,[(1,3,1<<10),(3,5,0)])
    invalid=b'BYpgJob1'+pack('>IIII',1,1,n,len(bad_shape))+bad_shape+raw
    with TemporaryDirectory() as tmp:
        d=Path(tmp);env=dict(os.environ,RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'));env.pop('RISC0_DEV_MODE',None)
        for name,input,success in [('valid',page.job,True),('excluded-original-LF',invalid,False),
                                   ('truncated-real-witness',page.job[:-1],False)]:
            (d/'job').write_bytes(input)
            p=subprocess.run([HOST,'execute',IMAGE,d/'job',d/'journal'],env=env,capture_output=True)
            require((p.returncode==0)==success,'wrong native admission '+name)
            if success:require((d/'journal').read_bytes()==page.journal,'incorrect original bounded-set statement')
    assert body.decode_plan(n,shape)==plans[0]


def negative(case,n):
    d=ROOT/(case+str(n));area=d/f'ordinary-{n}-few';_,trust,_,_,_,go=config(case)
    q=read_questions(codec.decode((area/'req').read_bytes()));dates=caps.decode((area/'dates').read_bytes())
    obj=transport((area/'warm').read_bytes());journal=(d/'exact.verified').read_bytes();guard,predicate=guards(case)
    def call(packet,license=predicate,binary=guard):
        return body.read(trust,'ordinary',dates,q,packet,ID.read_text().strip(),HOST,binary,go,installed=journal,predicate=license)
    expected=(area/'expected').read_bytes();baseline,_=call(obj)
    require(caps.encode([sha256(caps.encode(v)).digest() for v in baseline])==expected,'wrong source admission baseline')
    hdr=BytesIO(obj[6]);out=bytearray(obj[8]);selected=members(obj[5],n);off=0
    for i in range(n):
        size=natural(hdr);shape=take(hdr,natural(hdr));s=body.decode_plan(size,shape)
        shown=size-sum(b-a for a,b,_ in s)
        if i not in selected and shape and shown:
            out[off]^=1;break
        off+=size if i in selected else shown
    else:raise AssertionError('need an unreturned visible byte')
    changed=list(obj);changed[8]=bytes(out)
    faults=[('changed true visible byte at unchanged original hash',changed,predicate,guard)]
    spliced=list(obj);counts,side=obj[3];spliced[3]=[[1,counts[0]-1,*counts[1:]],side]
    faults.append(('different native byte page boundaries',spliced,predicate,guard))
    if case=='go':faults.append(('use exclusion-only bytes as unrestricted original loads',obj,None,GUARDS/'go/guard-sparse/check'))
    reasons={}
    for why,request,license,binary in faults:
        try:call(request,license,binary)
        except ValueError as e:reasons[why]=str(e)
        else:raise AssertionError('accepted '+why)
    s=obtain(case,n);no=body.prepare(s.raw,[[] for _ in s.raw],dates)
    expected=wanted(s,q);positions={p for ans in expected for p,_ in ans}
    sig=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
    full=body.delivery(no,s.raw,n,positions,dates,q,sig,b'')
    got,work=body.read(trust,'ordinary',dates,q,full,ID.read_text().strip(),Path('no-such-proof-verifier'),guard,go,predicate=predicate)
    require(tuple(got)==tuple(expected) and work['receipt_bytes']==work['certified_rows']==0,'unnecessary full-byte proof')
    if case=='sabre':
        other=d/f'ordinary-{n}-all';q2=read_questions(codec.decode((other/'req').read_bytes()))
        adversarial=transport((other/'warm-residual').read_bytes())
        included=members(adversarial[5],n);reader=BytesIO(adversarial[6]);edits=bytearray();done=False
        for i in range(n):
            size=natural(reader);shape=take(reader,natural(reader))
            if i in included and not done:
                spans=body.decode_plan(size,shape)
                if spans:
                    a,b,ex=spans[0];spans[0]=(a,b,ex | (1<<s.raw[i][a]));shape=body.encode_plan(size,spans);done=True
            edits.extend(varint(size)+varint(len(shape))+shape)
        require(done,'missing complete returned original with an exclusion');adversarial[6]=bytes(edits)
        try:body.read(trust,'ordinary',dates,q2,adversarial,ID.read_text().strip(),HOST,guard,go,
                      installed=(d/'single.verified').read_bytes(),predicate=predicate)
        except ValueError as e:
            require('returned native byte violates' in str(e),'unrelated rejection of an authenticated full output');reasons['false claim on fully returned row outside residual receipt']=str(e)
        else:raise AssertionError('accepted a false exclusion on a full returned native row')
    (d/'negative.json').write_text(json.dumps(dict(rejected=reasons,zero_receipt=work),indent=2)+'\n');print(case,reasons,flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case',choices=('go','sabre','fixture'));a.add_argument('n',type=int,nargs='?')
    v=a.parse_args();native_fixture() if v.case=='fixture' else negative(v.case,v.n)
