"""Verify the original indexed, byte and literal responses to exactly the same actual 464-row queries."""

from hashlib import sha256
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from build_byte_row_projection import ROOT,HOST,ID
import byte_row_projection as projected
from check_extended_source_queries import native,cold
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from check_source_cut_transport import BLOCKS,TAG,transform,restore as restore_seal
import external_prefix_caps as caps
import licensed_projection_receiver as licensed
import licensed_record_projection as outputs
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARDS
import request_dictionary_transport as dictionaries
import request_issuance_delta as delta
from registered_rows import VerifiedGroupSource
import shared_native_histories as full
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
import shared_window_service as views
from ct_semantic_index import verified_journal


def formats(obj,certificate,qwire,qs):
    tables=[dictionaries.dictionary(i,qwire,qs) for i in range(3)]
    choices=[]
    for permutation in ([-1] if certificate is None else [-1,*range(len(BLOCKS))]):
        ordered=list(obj)
        if permutation>=0:ordered[certificate]=TAG+bytes([permutation])+transform(ordered[certificate],permutation)
        packet,how=best_transport(ordered)
        choices.append((len(packet),packet,how,permutation))
        data=caps.encode(ordered)
        for sel,table in enumerate(tables):
            for method in (0,1):
                wire=dictionaries.encode(data,table,sel,method,3)
                choices.append((len(wire),wire,dictionaries.METHODS[method]+'/'+dictionaries.NAMED[sel],permutation))
    size,wire,kind,permutation=min(choices,key=lambda v:v[0]);other=(caps.decode(dictionaries.decode(wire,qwire,qs,False)[3:])
                 if wire.startswith(dictionaries.TAG) else transport(wire))
    if certificate is not None:other[certificate]=restore_seal(other[certificate])
    require(other==obj,'the source/answer wrapper changed original evidence')
    return size,kind,permutation,wire,other


def run(roles):
    s=obtain('sabre',464);d=ROOT/'sabre464';results={}
    dest=d/'strong-index-controls.json'
    if dest.exists():results=json.loads(dest.read_bytes())
    for role in roles:
        a=d/(role+'-464-few');qwire=(a/'req').read_bytes();qs=views.read_questions(codec.decode(qwire));dates=caps.decode((a/'dates').read_bytes())
        expected=tuple(wanted(s,qs));gold=caps.encode([sha256(caps.encode(v)).digest() for v in expected])
        require(gold==(a/'expected').read_bytes(),'different original source query cohort')
        p=transport((a/'cold').read_bytes());sig=p[1];native_obj=native(s,role,qs)
        arms={'byte':(p,2),'original-dir':(native_obj,1)}
        digest=signed.prove(s.trust.origin,s.signature,s.tree,464,s.notes,digest_only=True)
        if role=='ordinary':
            transformed=delta.packet(b'LPknownD',native_obj[-1],len(dates),qs,encode=True)
            arms['original-dir-from-requests']=([b'LPknownD',role,s.receipts[role].read_bytes(),digest,transformed],2)
            for choice in ('per-key','common'):
                proof,_=full.build(s,qs,choice,all_positions=full.key_positions(s.labels))
                pp=delta.packet(b'LPknownH',proof,len(dates),qs,encode=True)
                v=[b'LPknownH',role,s.receipts[role].read_bytes(),digest,pp]
                if all(v!=other for other,_idx in arms.values()):arms['original-postings-'+choice]=(v,2)
        else:arms['original-dir-short-signature']=([b'BGdig001',s.receipts[role].read_bytes(),digest,native_obj[-1]],1)
        for mode in range(3):arms['literal-'+str(mode)]=([b'RGfull01',sig,dates,mode,genesis.record_tape(s.raw,mode)],None)
        report={}
        for name,(item,cert) in arms.items():
            size,method,order,data,v=formats(item,cert,qwire,qs)
            if name=='byte':
                got,_=projected.read(s.trust,role,dates,qs,v,ID.read_text().strip(),HOST,GUARDS/'sabre/guard-sparse/check',s.notes)
            elif name.startswith('literal'):
                _,status,cal,k,tape=v;got,_=genesis.read_rows(s.trust,role,cal,qs,status,genesis.records(tape,k,464),
                                                s.reader,s.wasm,s.notes,through_terminal=True,transport_batch=256)
            elif v[0] in (b'LPknownD',b'LPknownH'):got=licensed.read_decoded('sabre',role,qs,v)
            elif v[0]==b'BGdig001':
                _,credential,signal,info=v
                with TemporaryDirectory() as tmp:
                    f=Path(tmp)/'origin.receipt';f.write_bytes(credential);journal=verified_journal(HOST,s.images[role],f)
                last,st=outputs.issued_endpoint(role,s.trust,journal);signed_size,root=signed.read_digest(s.trust.origin,st.size,st.raw,signal,s.notes)
                got=views.verify(role,VerifiedGroupSource(s.trust.rules(),last,signed_size,root),qs,info)
            else:got=cold(s,role,qs,v)
            require(tuple(got)==expected,'different actual held historical answers')
            report[name]=dict(bytes=size,transport=method,seal_shuffle=order,hash=sha256(data).hexdigest())
            print(role,name,size,method,order,flush=True)
        results[role]=report
        dest.write_text(json.dumps(results,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--role',choices=('ordinary','grouped'))
    role=parser.parse_args().role;run((role,) if role else ('ordinary','grouped'))
