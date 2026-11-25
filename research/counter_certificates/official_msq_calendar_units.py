"""Separate chronological and routed proof fields at the actual verified source cutoffs."""

import argparse
from collections import Counter
import json
from pathlib import Path

from catalog_splice_storage import COMMON
from check_official_merkle_square_roles import OUT
from packed_digit_runs import require
from vindex_dated_storage import _Sections


def depth(size,pos):
    require(0<=pos<size,'unissued chronological slot')
    start=0
    for j in reversed(range(size.bit_length())):
        if (size>>j)&1:
            if pos<start+(1<<j):
                return j
            start+=1<<j
    raise ValueError('unreachable original leaf')


def check(folder,source):
    report=json.loads((folder/'report.json').read_text())
    native=report['native'];roles=native['Roles']
    t=_Sections(source,(COMMON,),mapped=True,meter=False)
    try:
        require(t.config[0]==native['Rows'],'different normalized chronology')
        ids=[t.number('keys',p) for p in range(t.config[0])]
        freq=Counter(ids)
        # Source names are interned in increasing full-byte order. The Go
        # sample orders by frequency first, then that same lexical tie break.
        ordered=sorted(freq,key=lambda k:(-freq[k],k))
        m=native['Owners']
        watched=set(ordered) if m==len(freq) else {ordered[i*(len(freq)-1)//max(1,m-1)] for i in range(m)}
        clock=[t.number('occ_dates',i) for i in range(len(report['original_calendar']))]
    finally:
        t.close()
    selected=[i for i,k in enumerate(ids) if k in watched]
    require(len(selected)==native['MonitoredRows'],'cohort disagrees with the official harness')
    old=0
    ext_words=ext_calls=siblings=checks=zero=0
    previous={}
    per=[]
    for raw,n,added in zip(report['original_calendar'],clock,native['NewByEpoch'],strict=True):
        require(n-old==added,'different original publication cut')
        lower=(old & -old).bit_length()-1 if old else 0
        upper=depth(n,old-1) if old else 0
        ext=upper-lower+sum(1 for j in range(lower,upper) if not ((old-1)>>j)&1)
        count=visited=unchanged=0
        for p in selected:
            if p>=n:
                break
            h=depth(n,p)
            prior=previous.get(p,0)
            visited+=h-prior
            unchanged+=int(h==prior)
            previous[p]=h
            count+=1
        per.append(dict(raw_size=raw,native_size=n,added_occurrences=added,extension_digest_words=ext,
                        extension_compact_bytes=2+33*ext,owner_checks=count,no_new_ancestor=unchanged,
                        new_frozen_ancestors=visited))
        ext_words+=ext;ext_calls+=upper-lower;siblings+=visited;checks+=count;zero+=unchanged;old=n
    actual=roles['auditor adjacent extension'];incremental=roles['owner incremental each issuance'];one=roles['owner once at terminal']
    require(actual['Fields']['HashWords']==ext_words and actual['Verify']['Calls']==ext_calls and
            sum(x['extension_compact_bytes'] for x in per)==actual['CompactBytes'],'extension economics do not match stock Go')
    require(checks==incremental['Proofs'] and zero==incremental['Empty'] and incremental['Fields']==one['Fields'] and
            incremental['Verify']['Calls']-one['Verify']['Calls']==checks-one['Proofs'],
            'unexpected incremental versus lifetime source work')
    require(siblings==sum(depth(old,i) for i in selected),'lost an earlier frozen ancestor')
    if len(selected)==len(ids):
        require(siblings==native['Inventory']['CompleteValueSlots'],'complete prefix storage differs from owner incidence count')
    answer=dict(epochs=per,native_chronological_siblings=siblings,native_prefix_tree_siblings=incremental['Fields']['HashWords']-siblings,
                nonempty_rpc_control=dict(calls=checks-zero,compact_bytes=incremental['CompactBytes']-2*zero,
                    json_bytes=incremental['JSONBytes']-len(b'{"Siblings":[],"PrefixProofs":[]}')*zero,
                    generator_SHAKE_calls=incremental['Gen']['Calls']-zero,verifier_SHAKE_calls=incremental['Verify']['Calls']-zero),
                maximum_actual_epoch_extension_words=max(x['extension_digest_words'] for x in per),
                owner_bytes_per_inserted_monitored_occurrence=incremental['CompactBytes']/len(selected),
                owner_digest_words_per_inserted_monitored_occurrence=incremental['Fields']['HashWords']/len(selected),
                prior_key_hashes_retained=native['PreparedKeyHashes'],tracked_native_leaf_positions=native['MonitoredRows'])
    (folder/'calendar-units.json').write_text(json.dumps(answer,indent=2)+'\n')
    return answer


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');params=p.parse_args()
    case=params.case.removesuffix('-signed').removesuffix('-bare')
    source=Path('tmp/ordered-catalog-splice-2026-11-25')/case/'common'
    metrics=check(OUT/params.case,source)
    print(json.dumps({k:v for k,v in metrics.items() if k!='epochs'}))
