"""Price standard word-byte shuffling on real transparent receipts; the stock SDK still verifies the recovered bytes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

from check_derived_source_cut import pack,unpack
from check_source_cut_batch import CASES,read_direct,verify_packet
from check_source_cut_suffix import direct as native_suffix
from check_shared_window_service import open128
from packed_digit_runs import require


TAG=b'BUbytes1'
BLOCKS=(0,2048,8192)


def transform(data,choice,reverse=False):
    require(type(data) is bytes and len(data)>=12 and 0<=choice<len(BLOCKS),'invalid byte-shuffle transport')
    tag,n=unpack_from('<IQ',data)
    require(tag==1 and 0<n<=(len(data)-12)//4,'invalid fixed-int RISC Zero 3.1 succinct seal')
    size=4*n;step=4*(BLOCKS[choice] or n);out=bytearray(data[:12]);raw=memoryview(data)[12:12+size]
    for a in range(0,size,step):
        chunk=raw[a:a+step];count=len(chunk)//4
        if reverse:
            restored=bytearray(4*count)
            for j in range(4):restored[j::4]=chunk[j*count:(j+1)*count]
            out.extend(restored)
        else:
            for j in range(4):out.extend(chunk[j::4].tobytes())
    out.extend(data[12+size:])
    return bytes(out)


def restore(cert):
    if not cert.startswith(TAG):return cert
    require(len(cert)>len(TAG),'truncated shuffle choice')
    return transform(cert[len(TAG)+1:],cert[len(TAG)],True)


def run(case,base,root):
    _,cuts=CASES[case];src=base/case;image=(base/'source_cut_batch.id').read_text().strip()
    s=open128(case,temporary=root);outputs={}
    for stem in ('certified-all','certified-last','direct-shared-single','direct-joint','direct-dense',
                 'ordinary-direct-suffix','grouped-direct-suffix'):
        original=(src/stem).read_bytes();v=unpack(original);cert=v[1]
        candidates=[original]
        for i in range(len(BLOCKS)):
            v[1]=TAG+bytes([i])+transform(cert,i)
            assert restore(v[1])==cert
            candidates.append(pack(v))
        best=min(candidates,key=len);mode=candidates.index(best)
        (src/(stem+'.transparent.wire')).write_bytes(best)
        if stem.startswith('certified'):
            q=cuts[-1:] if stem.endswith('last') else cuts
            assert verify_packet(case,q,best,image,root,decode_receipt=restore)==verify_packet(case,q,original,image,root)
        elif stem.endswith('-suffix'):
            kind=stem.split('-')[0]
            assert native_suffix(kind,s.trust,s.images[kind],s.host,s.notes,cuts,best,decode_receipt=restore)==native_suffix(
                kind,s.trust,s.images[kind],s.host,s.notes,cuts,original)
        else:
            assert read_direct(case,cuts,best,root,decode_receipt=restore)==read_direct(case,cuts,original,root)
        outputs[stem]=dict(ordinary_bytes=len(original),optimized_bytes=len(best),all_candidates=list(map(len,candidates)),
                           shuffle_words=(BLOCKS[mode-1] if mode else None),seal_words=unpack_from('<Q',cert,4)[0],
                           recovered_receipt_sha256=sha256(cert).hexdigest())
    return dict(case=case,source_receipt_security_unchanged=True,bytes=outputs)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=CASES)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--base',type=Path,default=Path('tmp/batch-source-cut-2026-11-22'))
    a=p.parse_args();print(json.dumps(run(a.case,a.base,a.root),sort_keys=True))
