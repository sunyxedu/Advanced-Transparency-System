"""Open an untrusted common repair packet using only local provisional raw records and installed public trust."""

import argparse,sys
from hashlib import sha256
from pathlib import Path
from check_shared_window_genesis import config
import external_prefix_caps as caps
import licensed_record_projection as licensed
from licensed_projection_receiver import get_journal
from packed_digit_runs import require
from public_repair_service import source_projection,original_replay,unwire
import shared_window_codec as codec
from shared_window_service import read_questions


def read(case,kind,request,packet,cache,calendar,*,errors=0,stale=0):
    _,trust,_,wasm,reader,notes=config(case);q=read_questions(codec.decode(request))
    tag,mode,role,cert,signal,dates,sheet=unwire(packet)
    require(tag==b'HRpull01' and role==kind and type(dates) is list and dates==list(calendar) and dates,'unexpected original service')
    tag,n,bitmap,rows=caps.decode(cache)
    require(tag==b'HRcache1' and n==dates[-1] and type(rows) is list,'different provisional cache extent')
    ids=sorted(licensed.read_positions(n,bitmap));require(len(ids)==len(rows) and all(type(v) is bytes for v in rows),'invalid partial cache')
    bodies=dict(zip(ids,rows,strict=True));holes=set(range(n))-bodies.keys()
    if mode=='raw':
        require(not cert,'unexpected extra source for raw genesis')
        return original_replay(kind,trust,signal,dates,q,[bodies.get(i,b'') for i in range(n)],holes,errors,
                               sheet,reader,wasm,notes)[0]
    require(mode=='semantic','unapproved repair authority')
    journal=get_journal(case,kind,role,cert)
    try:out=licensed.predictions(reader,wasm,trust.policy,ids,bodies,True)
    except (RuntimeError,ValueError,BrokenPipeError,AssertionError):out={}
    guesses=[out.get(i,set()) for i in range(n)]
    return source_projection(kind,trust,role,journal,signal,dates,q,bodies,guesses,holes,errors,sheet,notes,
                             raw_errors=stale)[0]


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('kind');p.add_argument('request',type=Path);p.add_argument('packet',type=Path)
    p.add_argument('cache',type=Path);p.add_argument('--calendar',type=Path,required=True);p.add_argument('--errors',type=int,default=0);p.add_argument('--stale',type=int,default=0)
    a=p.parse_args();ans=read(a.case,a.kind,a.request.read_bytes(),a.packet.read_bytes(),a.cache.read_bytes(),caps.decode(a.calendar.read_bytes()),errors=a.errors,stale=a.stale)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in ans]))
