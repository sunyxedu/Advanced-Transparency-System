"""Recheck external source, historic pins, and permutation binding after changing one accepted complete packet."""

from contextlib import ExitStack
from copy import deepcopy
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import zstandard

from check_interleaved_native import HOME,inputs_for
from check_shared_window_genesis import config
import external_prefix_caps as caps
from interleaved_native_source import read
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions
from temporal_replay_tape import inflated


def check(case,role):
    dates,source,query,_=inputs_for(case,role)
    q=read_questions(codec.decode(query.read_bytes()))
    _,trust,_,wasm,reader,go=config(case)
    area=HOME/case/role
    _,flip,counts=caps.decode((area/'box0.head').read_bytes())
    get=lambda path:zstandard.ZstdDecompressor().decompress(path.read_bytes())
    ids=get(area/'ids0.zst')
    tapes=[get(area/f'box0-{j}.zst') for j in range(1,3 if role=='grouped' else 2)]
    outcomes={}
    def reject(label,qs=q,original=source,head=ids,streams=tapes,group_counts=counts):
        try:
            read(trust,role,dates,qs,original,reader,wasm,go,[BytesIO(s) for s in streams],group_counts,0,
                 reverse=flip,box_header=BytesIO(head),explicit_ids=True)
        except ValueError as error:
            outcomes[label]=str(error)
        else:
            raise AssertionError(f'accepted {label}')
    for field in (2,7):
        false=deepcopy(q);selector=1 if field==2 else 0
        target=max(r[selector] for r in q)
        for row in false:
            if row[selector]==target:row[field]=bytes(32)
        reject('raw pin' if field==2 else 'auxiliary pin',qs=false)
    damaged=list(tapes)
    damaged[0]=damaged[0][:-1]+bytes([damaged[0][-1]^2])
    reject('changed omitted leaf',streams=damaged)
    reject('extra selected ordinal',head=ids+b'\x00')
    if counts is not None:
        false=counts.copy();false[-1]+=1
        reject('old group count',group_counts=false)
    _,_,n=genesis.public_request(dates,q)
    with inflated(source) as (fmt,stream):
        evidence,rows,wasm_blob=genesis.unpack(b'GR1'+bytes([fmt])+stream.read(),n)
    with TemporaryDirectory() as temp:
        test=Path(temp)/'altered.wire'
        false=deepcopy(evidence)
        if case=='go':false[0]=b'unrecognized checkpoint'
        else:false[0][3]=b'incorrect signature'
        test.write_bytes(genesis.pack(false,rows,wasm_blob,levels=(3,))[0])
        reject('changed external signature',original=test)
        changed=rows.copy();changed[-1]+=b'1'
        test.write_bytes(genesis.pack(evidence,changed,wasm_blob,levels=(3,))[0])
        reject('different true source bytes',original=test)
    return outcomes


if __name__=='__main__':
    cases={c:{r:check(c,r) for r in ('ordinary','grouped')} for c in ('go','sabre')}
    (HOME/'origin-negatives.json').write_text(json.dumps(cases,indent=2)+'\n')
    print({(c,r):len(m) for c,v in cases.items() for r,m in v.items()})
