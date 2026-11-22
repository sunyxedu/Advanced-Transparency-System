"""Check a withheld input to a genuinely stateful WASM, and reject altered semantics and false origins in the stock Sabre service."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from check_ct_certified_service import policy
from check_shared_window_service import wanted
from check_licensed_record_projection import ROOT,isolated,test_negative
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from shared_window_service import pack_questions
import licensed_record_projection as licensed
import licensed_projection_receiver as receiver
from original_extension_indexes import build_case
import shared_window_codec as codec


def stateful(s):
    base=Path('tmp/full-vm-prefix-2026-11-21')
    wasm=base/'counter.wasm';digest=sha256(wasm.read_bytes()).digest()
    dates=[1,3,8];rows=s.raw[:dates[-1]];leaves={p:TreeHash.leaf(v) for p,v in enumerate(rows)}
    with policy(s.reader,wasm,digest) as run:truth=run(rows)
    a=0;report=[];names=sorted({k for ks in truth for k in ks});q=[[0,0,bytes(32),k,0,0,False,bytes(32)] for k in names]
    for i,b in enumerate(dates):
        pos=set(range(a,b));use=sorted(pos-{0});bodies={p:rows[p] for p in use}
        predicted=licensed.predictions(s.reader,wasm,digest,use,bodies,True)
        corrections=licensed.patch_labels(q,len(rows),pos,predicted,truth=truth)
        actual=licensed.patch_labels(q,len(rows),pos,predicted,wire=corrections)
        cert_rows,_=licensed.full_rows(actual,a,b,leaves)
        original,_=manifest.from_leaves(digest,a,[leaves[p] for p in range(a,b)],truth[a:b])
        stored=(base/'frames-counter'/str(i)/'source.journal').read_bytes()
        assert original.statement()==stored
        recovered=manifest.Manifest(digest,a,b-a,original.roots,cert_rows)
        assert recovered.statement()==stored
        differs=sum(set(truth[p])!=predicted.get(p,set()) for p in pos)
        if differs:
            untrusted={p:predicted.get(p,set()) for p in pos}
            wrong,_=licensed.full_rows(untrusted,a,b,leaves)
            assert manifest.Manifest(digest,a,b-a,original.roots,wrong).statement()!=stored
        report.append(dict(start=a,end=b,omitted=sorted(pos-set(bodies)),changed_predictions=differs,
                           exact_original_journal=sha256(stored).hexdigest()))
        a=b
    assert sum(v['changed_predictions'] for v in report)>1
    return report


def main():
    s=build_case('sabre',464);home=ROOT/'sabre464/ordinary';q=home/'sparse/request'
    meta=json.loads((home/'checked.json').read_text())['sparse'];label=meta['winners']['project/ordinary-fresh']
    path=home/'sparse'/(label.replace('/','-')+'.sw')
    bad=test_negative('sabre','ordinary',q,home/'install.wire',home/'trusted-housekeeping',path,home/'sparse')
    verified=receiver.decode(path.read_bytes())
    attacks=[]
    for key in ('origin-signature','changed-authority'):
        v=deepcopy(verified)
        if key=='origin-signature':v[3][0][1]+=1
        else:v[1]='carry'
        wrong=home/'sparse'/('wrong-'+key);wrong.write_bytes(codec.encode(v)[0])
        rej=isolated('read','sabre','ordinary',wrong,request=q)
        assert rej.returncode!=0
        attacks.append([key,rej.stderr.decode().splitlines()[-1]])
    # Exercise an independently held interior raw prefix below the first genuine native release, with no terminal pin supplied.
    old=s.views['ordinary'][1];requests=[[1,3,s.tree.at(3).root,s.labels[1][0],0,3,False,old.mapping]]
    suite=licensed.Workload(s,requests);data,_=suite.packet({1},suite.output)
    frame=[b'LPbatch1','ordinary',s.receipts['ordinary'].read_bytes(),suite.evidence,data]
    request=home/'old-only.request';packet=home/'old-only.wire'
    request.write_bytes(codec.encode(pack_questions(requests))[0]);packet.write_bytes(codec.encode(frame)[0])
    x=isolated('read','sabre','ordinary',packet,request=request)
    assert x.returncode==0,x.stderr[-800:]
    assert x.stdout==caps.encode([sha256(caps.encode(v)).digest() for v in wanted(s,requests)])
    result=dict(nonterminal_only=dict(raw_size=3,issuer=1,source_size=464,answers=len(suite.output)),
                stock_failures=bad+attacks,stateful_application=stateful(s),
                stateful_scope='the stateful counter fixture on the same signed raw Sabre originals; genuine checked RV journals, separate from the production-policy stock issuer')
    (ROOT/'stateful-negative.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':main()
