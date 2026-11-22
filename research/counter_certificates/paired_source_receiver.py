"""Read a genuine historical response using a verifier-selected STARK or Groth16 backend and public configuration only."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import age_core_recode as cores
from check_extension_crossover import brotli_bytes
from check_run_large_queries import distinct_routes
from check_shared_window_genesis import config
from check_source_cut_transport import restore
from check_derived_source_cut import unpack as compact_decode
from conditioned_issuer_carriage import convert
import external_prefix_caps as caps
import licensed_projection_receiver as native
from packed_digit_runs import require
import paired_source_backends as backend
import request_dictionary_transport as request_codec
import shared_successor_queries as rolling
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions
import single_successor_source as successor
import validity_cold_receiver as cap_reader
import validity_source as cap


def receive(case,proof,family,request,wire,calendar):
    q=read_questions(codec.decode(request));store,trust,_,wasm,mapper,notes=config(case)
    if wire.startswith(request_codec.TAG):wire=request_codec.decode(wire,request,q,family=='genesis')
    if family=='genesis':
        require(proof=='raw' and calendar is not None and not isinstance(calendar,bool),'independently supplied original publication calendar required')
        source=genesis.TAG+wire[3:4]+brotli_bytes(wire[4:],compress=False) if wire.startswith(b'GRB') else wire
        return genesis.read(trust,'ordinary',calendar,q,source,mapper,wasm,notes,transport_batch=256)[0]
    require(proof in ('groth16','stark'),'receipt type must be independently selected')
    obj=compact_decode(wire) if wire.startswith((b'CU0',b'CU1',b'CU2')) else native.decode(wire)
    if family in ('carry','ordinary','directory','full-native'):
        role='carry' if family=='carry' else 'ordinary'
        require(obj[1]==role and obj[0] in ({b'LPbatch1',b'LPframes'} if family in ('ordinary','carry') else
                {b'LPknownD',b'LPnative'} if family=='directory' else {b'LPknownH',b'LPfull01'}),
                'different historical source or evidence role')
        if proof=='stark':obj[2]=restore(obj[2])
        def verify(_host,image,receipt):return backend.verify(proof,image,receipt)
        # The semantic reader independently obtains image and trust from installed configuration.
        return native.read_decoded(case,'ordinary',q,obj,verify_program=verify)
    require(family in ('successor','compact31') and obj[0]==(b'SCshare1' if family=='successor' else b'AVcold01'),
            'different protected semantic source')
    if proof=='stark':obj[1]=restore(obj[1])
    image=backend.files(case,family)[0]
    with TemporaryDirectory() as tmp:
        rec=Path(tmp)/'receipt';rec.write_bytes(obj[1]);journal=backend.verify(proof,image,rec)
    tag,cert,link,fields=convert(obj,q,obj[2],encode=False,origin=trust.origin,go=notes)
    original=(store.parent/'final-binary_issuances.id').read_text().strip();signed=caps.decode(link)
    bh=cap_reader.BH.read_text().strip()
    if family=='successor':
        mode,parent,prior,body=fields;require(type(mode) is int and mode==1,'wrong successor chain')
        accepted=successor.bind_receipt('ordinary',trust,bh,original,notes,journal,parent,prior,signed,q,'per-key')
        return rolling.read(accepted,q,body)
    require(len(fields)==2,'incomplete licensed capped history')
    prior,body=fields
    base=bytes.fromhex(cap_reader.BASE.read_text().strip())
    approved=cores.bind('ordinary',trust,base,bytes.fromhex(bh),original,notes,q,[cert,prior,signed],journal,(3,1))
    return cap.read('ordinary',approved,q,body)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('backend',choices=['raw','stark','groth16']);p.add_argument('family')
    p.add_argument('request',type=Path);p.add_argument('response',type=Path);p.add_argument('--calendar',nargs='+',type=int)
    x=p.parse_args()
    with distinct_routes():values=receive(x.case,x.backend,x.family,x.request.read_bytes(),x.response.read_bytes(),x.calendar)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in values]))
