"""Check complete hybrid physical files against authenticated checkpoint rows and their matched original windows."""

import argparse
import json
import adaptive_incidence as hybrid
from adaptive_incidence_storage import price
from bench_incidence_directory import OUT,queries,source_batches
from check_catalog_splice_source import OUT as ORIGINAL,collect
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from packed_digit_runs import require
from vindex_external_audit import SourceValues


def run(case,ratio,all_heads):
    folder = OUT/case
    name = f'adaptive-{ratio}'
    pins = decode((folder/(name+'.pins')).read_bytes())
    rows,raw,dates,_,groups,_,_ = collect(case)
    store = SourceValues(ORIGINAL/case,existing=True)
    try:
        asks = list(queries(rows,raw,dates,groups,store))
    finally:
        store.close()
    owner = hybrid.Publisher(ratio)
    snaps = [owner.append(f)[0] for f in source_batches(rows,groups,dates)]
    require([s.pin.fields() for s in snaps] == pins,'different source-authenticated mixed roots')
    report_path = folder/(name+'-cache.json')
    result = json.loads(report_path.read_bytes()) if all_heads else {}
    for policy in (8,'adaptive'):
        for cached in (('all',) if all_heads else (False,True)):
            arm = f'{policy}'+('-all-heads' if cached=='all' else '-heads' if cached else '')
            meta = price(case,owner,snaps,asks,folder/(name+'-'+arm+'.rows'),policy,row_heads=cached)
            work = meta.pop('posting_reads')
            meta['serving'] = dict(queries=len(work),lookup_raw_leaf_reads=sum(w[0] for w in work),
                                   fresh_posting_joins=sum(w[1] for w in work),peak_fresh_posting_joins=max(w[1] for w in work),
                                   cached_posting_digests=sum(w[2] for w in work))
            result[arm] = meta
    save_report(report_path,result)
    print(case,name,[(k,r['file_bytes'],r['serving']['fresh_posting_joins']) for k,r in result.items()],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+')
    cli.add_argument('--ratio',type=int,default=1)
    cli.add_argument('--all-heads',action='store_true')
    a=cli.parse_args()
    for c in a.cases:
        run(c,a.ratio,a.all_heads)
