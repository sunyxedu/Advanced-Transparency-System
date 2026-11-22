"""Open exact historical BI query answers from an independently proved original history or an explicitly trusted local cosigner."""

import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess

import binary_historical_control as binary
from check_derived_source_cut import pack,unpack
from check_shared_window_service import open128,wanted
from check_source_cut_batch import _signed,refuse
from check_source_cut_suffix import native
from check_source_cut_transport import restore,transform,TAG
from check_source_extension import pinned
from checkpoint_service import State
import compact_checkpoint_query as compact
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path,verify_inclusion
import shared_window_genesis_head as signed


def source_context(trust,host,image,notes,receipt,signature):
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'original';f.write_bytes(restore(receipt))
        j=verified_journal(host,image,f)
    return native('ordinary',trust,image,j,signature,notes)


def read(case,mode,wire,queries,root,area,*,cached=None):
    trust,_,host,notes=pinned(case,root)
    image=(root/'horizon-projection-2026-11-21/final-binary_issuances.id').read_text().strip()
    packet=unpack(wire)
    require(type(packet) is list and len(packet)==6 and packet[0]==b'WPquery1','unrecognized witnessed source query')
    _,receipt,signature,leaf,point,proofs=packet
    r=Reader(leaf);require(r.take(8)==b'BIissue1' and r.take(32)==trust.rules().scope,'different original BI namespace')
    epoch=r.number(8);state=State.decode(r.take(72));vm=r.take(32);r.done()
    require(0<epoch<trust.rules().stride and len(queries)==len(proofs)>0,'wrong historical scope')
    origin='research.invalid/'+case+'/native-bi/'+trust.policy.hex()[:16]
    if mode=='witness':
        require(receipt==b'' and cached is None,'unexpected substitute source authority')
        _signed(trust,state.size,state.raw,signature,notes)
        anchors=dict(origin=origin,heads=[]);action='check-sign'
    else:
        require(mode in ('cold','warm','direct-cold','direct-warm'),'unknown checkpoint trust mode')
        if mode.endswith('cold'):
            require(cached is None,'unexpected shared state');cached=source_context(trust,host,image,notes,receipt,signature)
        else:require(receipt==b'' and signature==[] and cached is not None,'warm read needs the preverified genuine native issuer')
        tip=cached[1]
        require(epoch<=tip.index,'unknown older native release')
        anchors=dict(origin=origin,heads=[dict(time=0,size=tip.index,root=b64encode(tip.history).decode())]);action='check-root'
    if mode.startswith('direct-'):
        require(len(point)%32==0,'wrong original issuance opening');verify_inclusion(cached[1].index,epoch-1,TreeHash.leaf(leaf),cached[1].history,
            tuple(point[i:i+32] for i in range(0,len(point),32)))
    else:
        # The root-only verifier receives history roots freshly extracted from an accepted genuine receipt, not from the packet.
        with TemporaryDirectory() as tmp:
            t=Path(tmp);(t/'authority').write_text(json.dumps(anchors));(t/'leaf').write_bytes(leaf);(t/'opening').write_bytes(point)
            if mode=='witness':pub=area/case/'keys.public'
            else:pub=t/'unused-key';pub.write_text('{}')
            ok=subprocess.run([area/'witness-sdk',action,pub,t/'authority',str(epoch-1),t/'leaf',t/'opening'],capture_output=True)
            require(ok.returncode==0,'substituted original checkpoint or witness signature')
    answers=[]
    for q,v in zip(queries,proofs,strict=True):
        i,n,h,k,lo,hi,last,aux=q
        require(i==epoch and aux==state.mapping and n==state.size and h==state.raw,'different immutable native raw/auxiliary roots')
        answers.append(tuple(compact.read(service.profile(),4,state,n,h,k,lo,hi,last,v)))
    return tuple(answers)


def run(case,root,area):
    s=open128(case,temporary=root);folder=area/case/'r1-h1'
    issued=(folder/'selected.leaf').read_bytes();epoch=int.from_bytes(issued[40:48],'big');view=s.ordinary.states[epoch]
    assert issued[48:120]==view.state.encode() and issued[120:]==view.vm
    n=view.state.size
    keys=sorted({k for labels in s.labels[:n] for k in labels});require(keys,'sample needs a positive historic key')
    focus=max(keys,key=lambda k:sum(k in row for row in s.labels[:n]))
    queries=[[epoch,n,view.state.raw,k,0,n,last,view.state.mapping] for k in (focus,b'unseen-witness-query') for last in (True,False)]
    answers=tuple(wanted(s,queries));proofs=[s.ordinary.query(epoch,n,q[3],q[4],q[5],q[6]) for q in queries]
    area_case=area/case;sig=signed.prove(s.trust.origin,s.signature,s.tree,128,s.notes,digest_only=True)
    old_sig=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    cert=s.receipts['ordinary'].read_bytes()
    real=source_context(s.trust,s.host,s.images['ordinary'],s.notes,cert,sig)
    direct=b''.join(inclusion_path(s.catalogues['ordinary'].cut,epoch-1))
    cost={}
    (area_case/'questions').write_bytes(caps.encode(queries))
    for mode in ('witness','cold','warm','direct-cold','direct-warm'):
        opening=(folder/('signed.point' if mode=='witness' else 'root.point')).read_bytes() if not mode.startswith('direct') else direct
        def make(c):
            return pack([b'WPquery1',c,sig if mode.endswith('cold') else old_sig if mode=='witness' else [],issued,opening,proofs])
        wire=min((make(q) for q in (cert,TAG+b'\0'+transform(cert,0))) if mode.endswith('cold') else [make(b'')],key=len)
        cache=real if mode.endswith('warm') else None
        assert read(case,mode,wire,queries,root,area,cached=cache)==answers
        (area_case/(mode+'.query')).write_bytes(wire)
        wrong=[list(q) for q in queries];wrong[0][7]=bytes(32)
        refuse(lambda:read(case,mode,wire,wrong,root,area,cached=cache))
        cost[mode]=dict(full_bytes=len(wire),opening_bytes=len(opening),sha256=sha256(wire).hexdigest())
    return dict(case=case,actual_registered_epoch=epoch,raw_size=n,signed_size=real[2],answers=sum(map(len,answers)),windows=len(queries),
                held_application_mapping=view.state.mapping.hex(),modes=cost,queries='latest and complete, both actual and absent names')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('sabre','go'))
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--out',type=Path,default=Path('tmp/witnessed-semantic-subtrees-2026-11-22'))
    p.add_argument('--read',type=Path);p.add_argument('--mode',choices=('cold','direct-cold','witness'));p.add_argument('--questions',type=Path)
    a=p.parse_args()
    if a.read:
        ans=read(a.case,a.mode,a.read.read_bytes(),caps.decode(a.questions.read_bytes()),a.root,a.out)
        result=dict(windows=len(ans),occurrences=sum(map(len,ans)),sha256=sha256(caps.encode(ans)).hexdigest())
    else:result=run(a.case,a.root,a.out)
    print(json.dumps(result,sort_keys=True))
