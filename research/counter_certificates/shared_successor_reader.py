"""Verify a detached native, successor, or joint historical response from installed public trust and reader-held pins."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from alphabetic_source import expand_endpoint
import binary_historical_control as original
from check_extension_crossover import brotli_bytes
import external_prefix_caps as caps
import flat_sorted_source as flat
import mixed_successor_histories as mixed
from packed_digit_runs import require
import shared_native_histories as native
import shared_successor_queries as rolling
import shared_window_codec as codec
from shared_window_service import read_questions
from single_successor_service import installed
import single_successor_source as source


def verify(case,role,request,response):
    require(role in ('ordinary','grouped'),'wrong original native representation')
    cfg=installed(case,role)
    questions=read_questions(codec.decode(request))
    msg=(caps.decode(brotli_bytes(response[4:],compress=False)) if response.startswith(b'QXbr') else codec.decode(response))
    require(type(msg) is list and len(msg)==4,'unknown historical response')
    tag,receipt,sig,fields=msg
    signed=caps.decode(sig)
    with TemporaryDirectory() as workdir:
        proof=Path(workdir)/'issuer.receipt';proof.write_bytes(receipt)
        if tag==b'QXfullB1':
            require(role=='ordinary','original complete-history control requires an ordinary source')
            approved=original.verify_source(cfg.trust,cfg.native,[proof],cfg.host,signed,cfg.notes)
            return native.read(approved,questions,fields)
        require(type(fields) is list and len(fields)==4,'incomplete historical source witness')
        if tag==b'SCshare1':
            mode,parent,prior,body=fields
            require(type(mode) is int and mode==1,'incorrect source field')
        else:
            require(tag==b'QXmixSC1','unknown source')
            parent,prior,ordinary_prior,body=fields
        sc=source.accept(role,cfg.trust,cfg.source,cfg.bh,cfg.native,cfg.host,cfg.notes,
                         proof,parent,prior,signed,questions,'per-key')
    if tag==b'SCshare1':
        return rolling.read(sc,questions,body)
    if role=='ordinary':
        require(ordinary_prior==b'','duplicate original certificate')
        bi=sc.native.native
    else:
        end=sc.native.anchor.last;other=installed(case,'ordinary')
        expanded=expand_endpoint('ordinary',cfg.trust,[],ordinary_prior,end.size,end.epoch,end.chain,end.raw)
        bi=flat.bind('ordinary',cfg.trust,other.native,expanded,parent,signed,cfg.notes).native
    return mixed.read(sc,bi,questions,body)[0]


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('role');p.add_argument('request',type=Path);p.add_argument('response',type=Path)
    a=p.parse_args()
    answers=verify(a.case,a.role,a.request.read_bytes(),a.response.read_bytes())
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in answers]))
