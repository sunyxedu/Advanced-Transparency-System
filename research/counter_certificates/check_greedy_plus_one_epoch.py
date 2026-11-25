"""Reopen the actual old peaks for every recorded local +1 update and compare matching old windows."""

import argparse
from collections import Counter
from hashlib import sha256
import json

from bench_posting_block_catalog import windows
from catalog_splice_storage import IssuedWriter
from check_catalog_splice_source import OUT as SOURCE, collect
from check_carry_splice_source import compress
from check_greedy_plus_one_catalogues import BLOCK, OUT
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from local_cap_catalog_epoch import publish, verify
from ordered_catalog_receipt import digest
from ordered_catalog_splice import leaf
from packed_digit_runs import require


def check(case, include_windows):
    rows,raw,dates,labels,original,_,_=collect(case)
    folder=OUT/case
    old=decode((folder/'authorized.cbor').read_bytes())
    source,posts=[],{}
    for p,(ks,other) in enumerate(zip(labels,original,strict=True)):
        names=sorted(set(ks))
        require(names==sorted(set(other)),'changed protected raw source')
        hashed=TreeHash.leaf(rows[p])
        for k in names:
            source.append(leaf(k,p,hashed))
            posts.setdefault(k,[]).append(p)
    bank=IssuedWriter(source); packets=[]; stages=[]; current=[]; actual=[]; base=0
    rejects=0
    for epoch,(t,(size,r,n,expected)) in enumerate(zip(dates,old,strict=True)):
        require(t==size and raw.at(t).root==r,'different prior raw pin')
        fresh=source[base:n]
        current,packet,work=publish(current,fresh,certify=True)
        require([digest(v) for v in current]==expected,'pooled update changed original dyadic decisions')
        restored,reopened=verify(base,actual,fresh,packet,claimed=expected)
        require(work==reopened and restored==expected,'invalid authenticated source cut')
        if epoch in (1,len(dates)-1):
            tag,cut,plan=decode(packet)
            damaged=encode([tag,cut,[*plan,[work['merges']+1,[[0,2]]]]])
            for given,target in ((damaged,expected),(packet,[sha256(h).digest() for h in expected])):
                try:
                    verify(base,actual,fresh,given,claimed=target)
                except ValueError:
                    rejects+=1
                else:
                    raise ValueError('wrong original target or selector accepted')
        actual=restored
        bank.issue(n,current);base=n;packets.append(packet)
        stages.append(dict(raw_size=t,events=n,wire=len(packet),compressed=len(compress(packet)[0]),**work))
    (folder/'epoch-packets.cbor').write_bytes(encode(packets))
    result=dict(epochs=len(old),original_root_and_plan_negatives=rejects,stages=stages,
                old_cut_raw_bytes=sum(s['wire'] for s in stages),old_cut_compressed=sum(s['compressed'] for s in stages))
    if include_windows:
        report=json.loads((folder/'report.json').read_bytes())
        ident=bytes.fromhex(report['catalogue_identity'])
        trials=windows(SOURCE/case,folder/'issued.rows',ident,old,rows,posts,Counter({k:len(v) for k,v in posts.items()}),
                       'local-plus-one',controls=())
        compare={}
        for policy,location in [('posting',BLOCK/case),('reused-posting',BLOCK/'reuse'/case)]:
            control=json.loads((location/'report.json').read_bytes())
            require([r[:3] for r in decode((location/'authorized.cbor').read_bytes())]==[r[:3] for r in old]
                    and trials['answers']==control['windows']['answers'],'different genuine historical requests')
            method='posting-block' if policy=='posting' else 'reused-posting-block'
            compare[policy]=control['windows']['arms'][method]
        result.update(windows=trials,matching_posting_controls=compare)
    (folder/'epoch-report.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,result['epochs'],result['old_cut_raw_bytes'],result['old_cut_compressed'],
          result.get('windows',{}).get('arms',{}).get('local-plus-one'),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases',nargs='+')
    parser.add_argument('--windows',action='store_true')
    args=parser.parse_args()
    for case in args.cases:
        check(case,args.windows)
