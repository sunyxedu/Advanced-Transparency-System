"""Serve actual source-dependent executables to a fresh reader, sharing only the preapproved identities and verification software."""

import argparse
import json
from pathlib import Path

from check_extension_crossover import brotli_bytes
from check_language_handoff_service import detached
import external_prefix_caps as caps
import language_handoff_service as service
from licensed_projection_receiver import decode,formats
import request_dictionary_transport as conditional
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions


def run(case,c,n,kind):
    root=service.ROOT;logical=root/(case+'-'+str(c)+'-'+str(n)+'-full');closed=root/(case+'-'+str(c)+'-'+str(n)+'-wire')
    out=root/(case+'-'+str(c)+'-'+str(n)+'-fetched');out.mkdir(exist_ok=True)
    qw=(logical/'request').read_bytes();q=read_questions(codec.decode(qw));m=json.loads((logical/'producer.json').read_text())
    trust,program,wasm,notes=service.locations(case);meta=wasm.read_bytes();raw=kind=='genesis'
    w=(closed/(kind+'.wire')).read_bytes()
    if w.startswith(conditional.TAG):w=conditional.decode(w,qw,q,raw)
    if raw:
        if w[:3]==b'GRB':w=genesis.TAG+w[3:4]+brotli_bytes(w[4:],compress=False)
        sig,records,_=genesis.unpack(w,n)
        opts=[genesis.pack(sig,records,meta)[0]]
        for lay in range(3):opts.append(b'GRB'+bytes([lay])+brotli_bytes(caps.encode([sig,genesis.record_tape(records,lay),meta]),compress=True))
    else:
        if w[:3]==b'CU0':packet=caps.decode(w[3:])
        elif w[:3]==b'CU1':
            from check_derived_source_cut import unpack
            packet=unpack(w)
        else:packet=decode(w)
        opts=list(formats([b'LSload01',packet,program.read_bytes(),meta]))
    best=min(opts,key=len);d=out/(kind+'.wire');d.write_bytes(best)
    call=detached(case,'fetched-'+kind,logical/'request',d,m['dates'],out/(kind+'-stats.json'))
    assert call.returncode==0,call.stderr[-850:];assert call.stdout==(logical/'gold').read_bytes()
    result=dict(bytes=len(best),sizes=list(map(len,opts)),original_wasm=len(meta),original_rv=0 if raw else program.stat().st_size)
    (out/(kind+'.json')).write_text(json.dumps(result,indent=2)+'\n');print(case,kind,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    p.add_argument('role',choices=['genesis','endorsed']);a=p.parse_args();run(a.case,a.c,a.n,a.role)
