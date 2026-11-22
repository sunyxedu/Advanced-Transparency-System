"""Detached receiver for an approved coordinate source over held issuer or raw original checkpoints."""

import argparse
from pathlib import Path
import sys

from check_extension_crossover import brotli_bytes
import external_prefix_caps as caps
from native_crossover_reader import public_config
from packed_digit_runs import require
import run_position_source as source
import shared_window_codec as codec
import shared_window_service as native


def answer(case,kind,qfile,wire):
    original=kind if kind!='raw' else 'ordinary'
    config=public_config(case,original)
    image=(Path('tmp/run-source-control-2026-11-22/approved/run_position_source.id')).read_text().strip()
    req=codec.decode(qfile)
    qs=req if kind=='raw' else native.read_questions(req)
    obj=(caps.decode(brotli_bytes(wire[4:],compress=False)) if wire.startswith(b'QXbr') else codec.decode(wire))
    require(type(obj) is list and len(obj)==4 and obj[0]==b'QXruns01','wrong coordinate source envelope')
    _,cert,signed,data=obj
    require(type(data) is list and len(data)==2,'wrong coordinate verification packet')
    prior,packet=data
    return source.cold(kind,config.trust,image,config.original,config.host,config.notes,qs,
                       caps.encode([cert,prior,caps.decode(signed)]),packet)[0]


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['sabre','go'])
    p.add_argument('kind',choices=['raw','ordinary','grouped'])
    p.add_argument('question',type=Path)
    p.add_argument('wire',type=Path)
    a=p.parse_args()
    sys.stdout.buffer.write(caps.encode(answer(a.case,a.kind,a.question.read_bytes(),a.wire.read_bytes())))
