"""Check pointer-free posting caches both against independent ranked trees and the original authenticated files."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from bench_incidence_directory import OUT,queries,source_batches
from check_catalog_splice_source import OUT as PRIOR,collect
from check_incidence_merkle import tree
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode
from incidence_directory import Publisher,key_id
from incidence_implicit_posting import Policy,Posting
from incidence_merkle import POST,interval_cut,post_leaf,post_split
from incidence_storage import price
from packed_digit_runs import require
from vindex_dated_storage import _Sections,_packed,_write
from vindex_external_audit import SourceValues


def synthetic():
    from types import SimpleNamespace
    longest = 257
    values = [2*i+1 for i in range(longest)]
    raw_hash = [TreeHash.leaf(str(p).encode()) for p in range(2*longest+2)]
    raw = SimpleNamespace(subroot=lambda p,w:raw_hash[p])
    owner = SimpleNamespace(positions={key_id(b'a'):values})
    leaves = [post_leaf(p,raw_hash[p]) for p in values]
    total = 0
    with TemporaryDirectory() as tmp:
        for how in (2,4,8,16,'adaptive'):
            policy = Policy(how)
            sections = policy.build(owner,[b'a'],key_id,raw)
            sections.update(ploc=_packed([0,len(values)]),pos=_packed(values))
            path = Path(tmp)/'tape'
            _write(path,b'ICcheck1',[],sections)
            table = _Sections(path,(b'ICcheck1',),mapped=True,meter=False)
            try:
                db = SimpleNamespace(table=table,policy=policy,raw=raw,post_cache_hits=0,post_joins=0,post_leaves=0)
                for n in [*range(1,34),63,64,65,93,127,128,129,191,255,256,257]:
                    gold = tree(leaves[:n],post_split,POST)
                    for a in range(n):
                        for b in {a+1,n,(a+n+1)//2}:
                            db.post_cache_hits=db.post_joins=db.post_leaves=0
                            root = Posting(db,0,0,n)
                            _,parts,words = interval_cut(root,n,a,b)
                            _,expected,hidden = interval_cut(gold,n,a,b)
                            require((parts,words) == (expected,hidden),'sparse rank-addressed proof differs')
                            require(db.post_joins <= n.bit_length()+5*policy.threshold(n) and
                                    db.post_leaves <= b-a+5*policy.threshold(n),
                                    'old range rehashed unrelated chronological material')
                            total += 1
            finally:
                table.close()
    print('sparse posting windows',total,flush=True)


def run(case,head_options=False):
    rows,raw,dates,labels,verified,_,_ = collect(case)
    frames = source_batches(rows,verified,dates)
    folder = OUT/case
    store = SourceValues(PRIOR/case,existing=True)
    try:
        asks = list(queries(rows,raw,dates,labels,store))
    finally:
        store.close()
    report = json.loads((folder/'cache.json').read_bytes()) if head_options else {}
    for mode in ('fixed','frequency'):
        owner = Publisher(mode)
        snaps = [owner.append(x)[0] for x in frames]
        require([s.pin.fields() for s in snaps] == decode((folder/(mode+'.pins')).read_bytes()),'changed published roots')
        arms = report.get(mode,{})
        options = [(h,m) for h in (8,'adaptive') for m in (True,'all')] if head_options else [(h,False) for h in (None,2,8,'adaptive')]
        for how,materialized in options:
            arm = 'explicit' if how is None else str(how)
            if materialized:
                arm += '+all-heads' if materialized=='all' else '+heads'
            result = price(case,owner,snaps,asks,folder/(mode+'-'+arm+'.rows'),how,row_heads=materialized)
            work = result.pop('posting_reads')
            result['serving'] = dict(queries=len(work),lookup_raw_leaf_reads=sum(w[0] for w in work),
                                      fresh_posting_joins=sum(w[1] for w in work),peak_fresh_posting_joins=max(w[1] for w in work),
                                      cached_posting_digests=sum(w[2] for w in work))
            arms[arm] = result
        report[mode] = arms
    save_report(folder/'cache.json',report)
    print(case,{m:{k:r['file_bytes'] for k,r in v.items()} for m,v in report.items()},flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('cases',nargs='*',choices=['go144','sabre464','go49152','sabre','argon','go'])
    cli.add_argument('--synthetic',action='store_true')
    cli.add_argument('--head-options',action='store_true')
    a = cli.parse_args()
    if a.synthetic:
        synthetic()
    for case in a.cases:
        run(case,a.head_options)
