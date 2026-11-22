"""Consume only a declared calendar, supplied pins/packets, original public trust and the installed mapper."""

import argparse,sys
from hashlib import sha256
from pathlib import Path

import external_prefix_caps as caps
from check_shared_window_genesis import config
from shared_window_service import read_questions
import shared_window_codec as codec
from temporal_replay_reader import read


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('role');p.add_argument('calendar',type=Path)
    p.add_argument('request',type=Path);p.add_argument('wire',type=Path);p.add_argument('--advice',type=Path)
    p.add_argument('--mode',choices=('sha','private','cached','lattice','budget'),default='sha')
    p.add_argument('--lanes',type=int,default=16);p.add_argument('--slots',type=int,default=4096)
    a=p.parse_args()
    _,trust,_,wasm,reader,go=config(a.case)
    calendar=caps.decode(a.calendar.read_bytes())
    requests=read_questions(codec.decode(a.request.read_bytes()))
    aux=(a.advice,a.mode,a.lanes,False) if a.advice else None
    answers,_=read(trust,a.role,calendar,requests,a.wire,reader,wasm,go,conditioned=True,residual_limit=a.slots,remote=aux)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in answers]))


if __name__=='__main__':main()
