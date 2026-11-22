"""Read one certified old semantic answer using only the installed verifying code and original public keys."""

from hashlib import sha256
from dataclasses import replace
import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from packed_digit_runs import require
import shared_window_codec as codec
from shared_window_service import read_questions
import validity_source as source
import validity_update_source as update
import weighted_validity_source as weighted
import age_core_recode as cores

PUBLIC=Path('tmp/age-validity-2026-11-22')
BASE=PUBLIC/'approved/age_validity_source.id'
BH=Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id')
IMAGES={'static':BASE,'step':PUBLIC/'step-approved/age_validity_step.id','weighted':PUBLIC/'weight-approved/weighted_validity.id'}
IMAGES.update({k:PUBLIC/'compact-approved/core_validity.id' for k in ('compact31','compact23')})
HOST=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')


def read(case,kind,profile,request,wire,extra=0):
    store,trust,_,_,_,notes=config(case)
    q=read_questions(codec.decode(request)) if kind!='raw' else caps.decode(request)
    data=caps.decode(brotli_bytes(wire[4:],compress=False)) if wire.startswith(b'QXbr') else codec.decode(wire)
    tag,receipt,encoded,body=data
    require(tag in (b'AVcold01',b'AVdirect') and len(body)==(3 if tag==b'AVdirect' else 2),'unsupported historical query')
    prior,packet=body[:2]
    parts=[receipt,caps.decode(encoded)] if kind=='raw' else [receipt,prior,caps.decode(encoded)]
    issuer=None if kind=='raw' else (store.parent/('final-binary_issuances.id' if kind=='ordinary'
                                    else 'final-registered_rows.id')).read_text().strip()
    direct=tag==b'AVdirect'
    require(not direct or profile in ('compact31','compact23'),'unexpected public recoding')
    image=(BASE if direct else IMAGES[profile]).read_text().strip()
    base=bytes.fromhex(BASE.read_text().strip());bh=bytes.fromhex(BH.read_text().strip())
    with TemporaryDirectory() as tmp:
        cert=Path(tmp)/'receipt';cert.write_bytes(receipt)
        journal=verified_journal(HOST,image,cert)
    if profile in ('compact31','compact23'):
        pair=divmod(int(profile[-2:]),10)
        if direct:
            original=source.bind(kind,trust,bh,issuer,notes,q,parts,journal)
            require(original.uniform is True,'different original physical layout')
            root=cores.recode(original.count,original.root,*pair,body[2])
            state=replace(original,root=root,uniform=cores.LicensedShape(original.count,pair,True))
        else:state=cores.bind(kind,trust,base,bh,issuer,notes,q,parts,journal,pair)
    elif profile=='weighted':
        state=weighted.bind(kind,trust,base,bh,issuer,notes,q,parts,journal,extra=extra)
    else:
        if profile=='step':journal=update.unwrap(journal,bytes.fromhex(image),base,bh)
        state=source.bind(kind,trust,bh,issuer,notes,q,parts,journal)
    return source.read(kind,state,q,packet)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('case','kind','profile'):p.add_argument(name)
    p.add_argument('request',type=Path);p.add_argument('response',type=Path);p.add_argument('extra',type=int)
    p.add_argument('--answer-digests',action='store_true');a=p.parse_args()
    answers=read(a.case,a.kind,a.profile,a.request.read_bytes(),a.response.read_bytes(),a.extra)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in answers] if a.answer_digests else answers))
