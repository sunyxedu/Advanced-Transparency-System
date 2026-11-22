"""Read a complete native-pinned historical session with installed public trust and zero cached log state."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import alphabetic_range_service as ranges
import alphabetic_source as alphabetic
from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from packed_digit_runs import require
import rank_batch_service as binary
import rank_source_windows as source
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_service as windows
import snapshot_window_service as flat


RANGE=b'QXrange3'
SORTED=b'QXflat01'
GENESIS=b'GRB'


@dataclass(frozen=True)
class Installed:
    trust:object
    wasm:Path
    reader:Path
    notes:Path
    host:Path
    original:str
    fused:str
    interval:str
    prefix:str
    flat:str


def public_config(case,kind,root=Path('tmp')):
    require(kind in ('ordinary','grouped'),'wrong native issuer role')
    store,trust,_,wasm,reader,notes=config(case)
    # config loads the public Trust record. History, receipt and corpus paths never enter this receiver.
    image=store.parent/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')
    area=root/'range-source-2026-11-22'
    ids=[image,area/'resume/alphabetic_ranges.id',area/'alphabetic_source.id',
         root/'alphabetic-source-2026-11-22/nested/alphabetic_source.id',
         root/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id']
    return Installed(trust,wasm,reader,notes,root/'ct-semantic-vm-2026-11-18/target/release/ct-semantic-host',
                     *(p.read_text().strip() for p in ids))


def carriage(value):
    # Keep the signed CT head representation identical to check_extended_source_queries.checked().
    tag,certificate,signed,proof=value
    obj=[tag,certificate,caps.encode(signed),proof]
    standard,lengths=codec.encode(obj)
    compressed=b'QXbr'+brotli_bytes(caps.encode(obj),compress=True)
    return standard,compressed,lengths


def full_calendar(requests):
    endpoints={}
    for q in requests:
        i,n,h,_,_,_,_,aux=q
        require(endpoints.setdefault(i,(n,h,aux))==(n,h,aux),'conflicting original issuance pins')
    require(sorted(endpoints)==list(range(len(endpoints))) and endpoints[0][0]==0,'complete historical calendar required')
    dates=[endpoints[i][0] for i in range(1,len(endpoints))]
    require(dates==sorted(set(dates)) and bool(dates) and dates[0]>0,'invalid pinned release sequence')
    return dates


def read(installed,kind,qwire,response):
    q=windows.read_questions(codec.decode(qwire))
    if response.startswith((genesis.TAG,GENESIS)):
        if response.startswith(GENESIS):
            require(len(response)>4 and response[3]<3,'invalid raw Brotli framing')
            response=genesis.TAG+response[3:4]+brotli_bytes(response[4:],compress=False)
        return genesis.read(installed.trust,kind,full_calendar(q),q,response,
                            installed.reader,installed.wasm,installed.notes,transport_batch=256)[0]
    value=(caps.decode(brotli_bytes(response[4:],compress=False)) if response.startswith(b'QXbr') else codec.decode(response))
    require(type(value) is list and len(value)==4,'invalid cold proof envelope')
    tag,cert,encoded,proof=value
    require(type(cert) is bytes and type(encoded) is bytes,'invalid provenance fields')
    signature=caps.decode(encoded)
    if tag in (RANGE,SORTED):
        require(type(proof) is list and len(proof)==2 and type(proof[0]) is bytes,'missing native issuer reference')
        prior,packet=proof
        context=caps.encode([cert,prior,signature])
        if tag==RANGE:
            # The installed fusion image also understands earlier source modes. Bind this named arm to v3.
            with TemporaryDirectory() as temp:
                path=Path(temp)/'source.receipt'
                path.write_bytes(cert)
                journal=verified_journal(installed.host,installed.fused,path)
            require(journal.startswith(b'ARcover3'),'expected snapshot-resumed native range source')
            common=ranges._common(journal,installed.interval,installed.prefix)
            if prior.startswith(b'ASold001'):
                prior=alphabetic.expand_claim(kind,installed.trust,q,prior,common)
            approved=ranges.bind_source(kind,installed.trust,installed.interval,installed.original,prior,journal,
                                        signature,installed.notes,prefix_image=installed.prefix)
            return ranges.read(kind,approved,q,packet)[0]
        return flat.cold(kind,installed.trust,installed.flat,installed.original,installed.host,installed.notes,q,context,packet)
    if tag==b'RCorig01':
        return source.cold(kind,installed.trust,installed.host,installed.notes,q,caps.encode([tag,cert,signature,proof]))[0]
    if tag==b'RBcold01':
        require(kind=='ordinary','ordinary-only source')
        return binary.cold(installed.trust,installed.original,installed.host,installed.notes,q,
                           caps.encode([tag,cert,signature,proof]))[0]
    require(tag==b'GXcold01' and kind=='grouped','unknown native source')
    original=windows.original_source(kind,installed.trust,installed.original,installed.host,installed.notes,
                                     caps.encode([cert,signature]))
    return windows.verify(kind,original,q,proof)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['go','sabre'])
    p.add_argument('kind',choices=['ordinary','grouped'])
    p.add_argument('request',type=Path)
    p.add_argument('response',type=Path)
    a=p.parse_args()
    result=read(public_config(a.case,a.kind),a.kind,a.request.read_bytes(),a.response.read_bytes())
    sys.stdout.buffer.write(caps.encode(result))
