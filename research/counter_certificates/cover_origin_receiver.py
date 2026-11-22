"""Read a delivered historical cover packet using only installed public code and origin keys."""

import argparse
from pathlib import Path
import sys

import causal_cover_source as causal
from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
import covering_history as cv
import external_prefix_caps as caps
from packed_digit_runs import require
import shared_window_codec as codec
from shared_window_service import read_questions


def receive(case,kind,program,request,response):
    store,trust,_,_,_,notes=config(case)
    q=read_questions(codec.decode(request)) if kind!='raw' else caps.decode(request)
    home=Path('tmp/history-layout-2026-11-22')
    tag,cert,sign,content=(caps.decode(brotli_bytes(response[4:],compress=False))
                           if response[:4]==b'QXbr' else codec.decode(response))
    require(tag in (b'CVcold01',b'CAcold01',b'C2cold01') and type(content) is list and len(content)==2,
            'invalid typed range service')
    issuer=(store.parent/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')).read_text().strip() if kind!='raw' else None
    signature=caps.decode(sign);prior,body=content
    ctx=caps.encode([cert,signature] if kind=='raw' else [cert,prior,signature])
    host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    base=Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id')
    if tag==b'CVcold01':
        require(program=='static','unexpected source protocol')
        img=(home/'cover-approved/covering_history.id').read_text().strip()
        state=cv.open_source(kind,trust,img,bytes.fromhex(base.read_text().strip()),issuer,host,notes,q,ctx)
        return cv.read(kind,state,q,body)
    seeded=None
    if tag==b'CAcold01':
        require(program=='causal','unexpected live source protocol')
        img=(home/'causal-approved/causal_cover.id').read_text().strip()
    else:
        require(program=='seeded','unexpected bootstrap protocol')
        img=(home/'seeded-approved/seeded_causal_cover.id').read_text().strip()
        seeded=tuple(bytes.fromhex(p.read_text().strip()) for p in (home/'causal-seed-approved/causal_cover_seed.id',
                       home/'cover-approved/covering_history.id',base))
    state,budget=causal.opened(kind,trust,bytes.fromhex(img),issuer,host,notes,q,ctx,seeded=seeded)
    return cv.read(kind,state,q,body,live_max=budget)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('case','kind','program'):
        p.add_argument(name)
    p.add_argument('request',type=Path);p.add_argument('response',type=Path)
    a=p.parse_args()
    sys.stdout.buffer.write(caps.encode(receive(a.case,a.kind,a.program,a.request.read_bytes(),a.response.read_bytes())))
