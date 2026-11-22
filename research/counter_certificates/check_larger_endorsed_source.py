"""Use one real resolved prior credential, selective native RAM, query-derived old key openings, and the full authenticated future."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_language_handoff_service import data,detached
from check_shared_native_histories import obtain
from check_source_cut_transport import TAG,transform
import external_prefix_caps as caps
import language_handoff_service as service
import language_source_transport as parts
from licensed_projection_receiver import decode,formats
import rank_source_windows as ranks
import shared_window_codec as codec
from shared_window_service import read_questions


def run(case,c,n):
    area=service.ROOT/(case+'-'+str(c)+'-'+str(n)+'-full');seed=service.ROOT/(case+str(c)+'-seed')
    out=service.ROOT/(case+'-'+str(c)+'-'+str(n)+'-endorsed');out.mkdir(exist_ok=True)
    corpus,labels,_,_=data(case,n);old=obtain(case,c);truth=(area/'gold').read_bytes()
    q=read_questions(codec.decode((area/'request').read_bytes()));desc=json.loads((area/'producer.json').read_text())
    a=decode((area/'language.wire').read_bytes());suffix={}
    for j,ns in enumerate(labels[c:],c):
        for k in set(ns):suffix.setdefault(k,[]).append(j)
    noq,_=service.old_queries(q,c,len(old.views['ordinary'])-1,old.views['ordinary'][-1],suffix)
    available=set(suffix);oldnames={k for ls in old.labels for k in ls};requested={v[3] for v in noq}
    options=[('full-groups',a[4],a[5])]
    for use in (False,True):
        given=available if use else set()
        unknown=oldnames-given-requested
        for label,provide in [('none',set()),('short',{k for k in unknown if len(k)<32}),('all',unknown)]:
            p,_=ranks.build(old,noq,known_names=given|provide,early=False)
            options.append((('future-' if use else 'self-')+label,[b'LSrank01',use,sorted(provide),p],b''))
    cert=(seed/'endorsement.receipt').read_bytes();a[1]=cert;a[2]=(seed/'memory.sparse').read_bytes();a[6]=b'';a[-1]='endorsed'
    raw=a[9];a[9]=None
    body=min(parts.candidates(raw),key=len)
    ranked={}
    for title,query,signed in options:
        a[4]=query;a[5]=signed
        for k in [None,0,1,2]:
            a[1]=cert if k is None else TAG+bytes([k])+transform(cert,k)
            header=min(parts.candidates(caps.encode(a)),key=len)
            label=title+'/'+str(k)
            ranked[label]=(len(header),header,list(a))
    top=min(ranked,key=lambda s:ranked[s][0]);header=ranked[top][1]
    w=parts.join(header,body);obj=ranked[top][2];obj[9]=raw
    whole=formats(obj);wire=min((*whole,w),key=len)
    path=out/'endorsed.wire';path.write_bytes(wire)
    start=perf_counter();receipt=detached(case,'endorsed',area/'request',path,desc['dates'],out/'reader.json')
    assert receipt.returncode==0,receipt.stderr[-1000:];assert receipt.stdout==truth
    checked=json.loads((out/'reader.json').read_bytes());assert checked['old_native_independently_proved'] and checked['derived_terminal']==desc['truthful_source'] and checked['later_original_bi']==desc['canonical_native_end']
    result=dict(seed=c,end=n,answer_sha256=sha256(truth).hexdigest(),cold=len(wire),seconds=perf_counter()-start,
        source_certificate_bytes=len(cert),original_source_transitions=n-c,wire_sha256=sha256(wire).hexdigest(),selected_old_encoding=top,
        old_routed_keys=len(oldnames),old_keys_repeated_in_authenticated_suffix=len(oldnames&available),opaque_state_bytes=len(a[2]),
        parts_bytes=len(w),whole_SW=len(whole[0]),whole_Brotli=len(whole[1]),raw_suffix_component=len(body),
        old_options={k:v[0] for k,v in ranked.items()})
    (out/'verified.json').write_text(json.dumps(result,indent=2)+'\n');print(case,n,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.c,a.n)
