"""Select complete verified window packets under the same byte codecs offered to the original VIndex."""

import argparse
from collections import Counter,defaultdict
from hashlib import sha256
import json

from bench_incidence_directory import OUT,queries
from check_carry_splice_source import compress
from check_catalog_splice_source import OUT as ORIGINAL,collect
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from incidence_query import read,serve
from incidence_query_codec import alternatives
from incidence_storage import Reader
from packed_digit_runs import require
from vindex_external_audit import SourceValues


def check(case):
    folder = OUT/case
    rows,raw,dates,_,approved,_,_ = collect(case)
    rawstore = SourceValues(ORIGINAL/case,existing=True)
    try:
        asks = list(queries(rows,raw,dates,approved,rawstore))
    finally:
        rawstore.close()
    ref = json.loads((folder/'report.json').read_bytes())
    report = {}
    for mode in ('fixed','frequency'):
        identity = bytes.fromhex(ref['arms'][mode]['archive']['identity'])
        db = Reader(case,folder/(mode+'.rows'),identity)
        totals,bins = Counter(),defaultdict(Counter)
        answers = []
        try:
            for e,t,k,lo,hi,last,hits,bodies,sides in asks:
                snap = db.snapshot(e+1)
                client = db.request(k)
                original,ps = serve(client,snap,t,k,lo,hi,latest=last)
                require(hits == ps,'different original source positions')
                prices = []
                for name,w in alternatives(client,snap,k,lo,hi,last,original):
                    actual = read(snap.pin,mode,t,k,lo,hi,w,bodies,latest=last)
                    require(actual == list(zip(hits,bodies)),'incorrect native query variant')
                    whole = len(compress([w,bodies,sides])[0])
                    native = len(compress([w,bodies])[0])
                    prices.append((whole,name,len(w),native))
                whole,name,index,native = min(prices)
                charge = dict(queries=1,returned=len(hits),complete_held_bytes=whole,native_held_bytes=min(p[-1] for p in prices),
                              standard=prices[0][0],index_cbor_or_binary=index,**{'selected_'+name:1})
                totals.update(charge)
                what = 'empty-range' if lo == hi else 'absent' if k.startswith(b'!!') else 'latest' if last else 'full' if lo==0 else 'suffix'
                bins[what].update(charge)
                answers.append([len(hits),sha256(encode([hits,tuple(TreeHash.leaf(r) for r in bodies)])).digest()])
            old = ref['arms'][mode]['windows']
            require(sha256(encode(answers)).hexdigest() == old['answers'] and totals['standard'] == old['total']['held_complete_bytes'],
                    'different request schedule or accounting')
            report[mode] = dict(totals=dict(totals),cohorts={k:dict(b) for k,b in bins.items()},answers=old['answers'])
        finally:
            db.close()
    save_report(folder/'compact.json',report)
    print(case,[(k,v['totals']['complete_held_bytes']) for k,v in report.items()],flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+')
    for c in parser.parse_args().cases:
        check(c)
