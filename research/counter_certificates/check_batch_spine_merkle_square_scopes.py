"""Independently enroll the original MerkleSquare heads using only true approved source records and public code."""

from hashlib import sha256
import json
import os
import subprocess
import sys

from bench_batch_spine_merkle_square import OUT
from check_catalog_splice_source import collect
from check_matched_vindex_pages import save_report
from check_official_merkle_square_roles import b64,un
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def test(case,mode):
    rows,raw,dates,_,licensed,policy,source=collect(case)
    entries=[];cuts=[];before=0
    for n in dates:
        for i in range(before,n):
            h=b64(TreeHash.leaf(rows[i]))
            entries.extend(dict(Key=b64(k),Leaf=h,RawPos=i) for k in sorted(set(licensed[i])))
        cuts.append(dict(RawEnd=n,N=len(entries)))
        before=n
    req=dict(Entries=entries,Cuts=cuts,IssueOnly=True,Signed=mode=='signed')
    heads=json.loads(subprocess.check_output([OUT/'replay-bin/clean'],input=json.dumps(req,separators=(',',':')).encode(),
                                             env=dict(os.environ,GOMAXPROCS='1')))
    folder=OUT/case/mode
    pins,qs,sign=decode((folder/'requests').read_bytes())
    require(sign==req['Signed'] and len(heads)==len(cuts),"unrelated independent issuer")
    whole=[[v['Size'],[un(h) for h in v['Roots'] or ()]] for v in heads]
    for (e,n,root),amount,peaks in pins:
        require(dates[e-1]==n and raw.at(n).root==root and [amount,peaks]==whole[e-1],"wrong held original native scope")
    path=folder/'issued-epochs'
    if path.exists():require(decode(path.read_bytes())==whole,"unrelated intermediate native head")
    (folder/'independently-issued').write_bytes(encode(whole))
    save_report(folder/'provenance.json',dict(original=source,policy=policy.hex(),issued=len(whole),occurrences=len(entries),
                pinned_queries=len(qs),pinned_distinct_epochs=len(set(p[0][0] for p in pins)),
                whole_equal_to_stored_producer=path.exists(),head_bytes_sha256=sha256(encode(whole)).hexdigest()))
    print(case,mode,len(whole),len(qs),flush=True)


if __name__=='__main__':test(sys.argv[1],sys.argv[2])
