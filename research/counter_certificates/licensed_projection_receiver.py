"""A cold historical reader and an explicitly separate, locally installed original-issuer receipt cache."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import licensed_record_projection as bulk
import origin_conditioned_genesis as full_genesis
from monotone_graph import Reader
from packed_digit_runs import require
import rank_batch_service as ordinary_directory
import registered_rows as grouped
import request_issuance_delta as side
import shared_native_histories as histories
import shared_window_codec as codec
import shared_window_genesis_head as origin
from shared_window_service import read_questions
from vindex_history import digest,uint


def formats(obj):
    return codec.encode(obj)[0],b'QXbr'+brotli_bytes(caps.encode(obj),compress=True)


def decode(data):
    return caps.decode(brotli_bytes(data[4:],compress=False)) if data.startswith(b'QXbr') else codec.decode(data)


def get_journal(case,kind,source,data):
    store,trust,_,_,_,_=config(case)
    require(kind in ('ordinary','grouped') and source in ('carry',kind),'unsupported original mapper or issuer')
    image=(trust.raw_image.hex() if source=='carry' else (store.parent/('final-binary_issuances.id' if kind=='ordinary' else
                'final-registered_rows.id')).read_text().strip())
    host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    with TemporaryDirectory() as scratch:
        p=Path(scratch)/'source.receipt';p.write_bytes(data)
        return verified_journal(host,image,p)


def endpoint(kind,trust,journal):
    p=trust.rules();r=Reader(journal)
    require(trust.parts[2]==2 and r.take(8)==(b'BIclaim1' if kind=='ordinary' else b'BGclaim2') and
            r.take(2)==bytes((2,p.bits)) and r.take(32)==p.scope and r.take(32)==trust.raw_image,'wrong original issuer domain')
    typ=binary.Endpoint if kind=='ordinary' else grouped.State
    first,end=typ.parse(r),typ.parse(r);r.done()
    require(first==(binary.genesis(p) if kind=='ordinary' else grouped.genesis(p)) and 0<end.index<p.stride,'wrong original history')
    return end,end.state if kind=='ordinary' else end.cut


def install(case,kind,setup):
    tag,cert,signal=decode(setup)
    require(tag==b'LPahead1','invalid installation message')
    _,trust,_,_,_,notes=config(case)
    journal=get_journal(case,kind,kind,cert)
    _,v=endpoint(kind,trust,journal)
    n,h=origin.read_digest(trust.origin,v.size,v.raw,signal,notes)
    return caps.encode([b'LPknown1',kind,trust.origin,journal,v.size,v.raw,n,h])


def read(case,kind,qwire,wire,retained=None):
    _,trust,_,wasm,reader,notes=config(case)
    q=read_questions(codec.decode(qwire))
    tag,source,cert,signal,body=decode(wire)
    require(kind in ('ordinary','grouped') and source in ('carry',kind),'unknown source authority')
    if retained is None:
        journal=get_journal(case,kind,source,cert)
        cached=None
    else:
        require(cert==b'' and signal==b'' and source==kind,'cannot replace an installed issuer')
        sig,role,name,journal,sz,raw,n,h=caps.decode(retained)
        require((sig,role,name)==(b'LPknown1',kind,trust.origin) and uint(sz) and uint(n) and digest(raw) and digest(h),'wrong local issuer scope')
        cached=sz,raw,n,h
    if tag==b'LPrawold':
        require(cached is not None,'the original issuer must have already been independently installed')
        return full_genesis.read(kind,trust,journal,cached,q,body,reader,wasm)
    if tag==b'LPbatch1':return bulk.read(kind,trust,source,journal,signal,q,body,reader,wasm,notes,installed_raw=cached)[0]
    require(kind=='ordinary' and source==kind,'original BI directory proof requires the ordinary issuer')
    end,v=endpoint(kind,trust,journal)
    if cached:
        require(cached[:2]==(v.size,v.raw),'different retained issuer')
        n,h=cached[2:]
    else:n,h=origin.read_digest(trust.origin,v.size,v.raw,signal,notes)
    accepted=(trust.rules(),end,n,h)
    if tag in (b'LPknownD',b'LPknownH'):
        body=side.packet(tag,body,end.index,q,encode=False)
        tag=b'LPnative' if tag==b'LPknownD' else b'LPfull01'
    if tag==b'LPnative':return ordinary_directory.read(accepted,q,body)[0]
    require(tag==b'LPfull01','unknown response type')
    return histories.read(accepted,q,body)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('action',choices=['install','read']);cli.add_argument('case');cli.add_argument('kind')
    cli.add_argument('packet',type=Path);cli.add_argument('--request',type=Path);cli.add_argument('--installed',type=Path)
    a=cli.parse_args()
    if a.action=='install':sys.stdout.buffer.write(install(a.case,a.kind,a.packet.read_bytes()))
    else:
        ans=read(a.case,a.kind,a.request.read_bytes(),a.packet.read_bytes(),a.installed.read_bytes() if a.installed else None)
        sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in ans]))
