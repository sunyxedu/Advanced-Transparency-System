"""Run explicit paper-inspired HuffMHT controls on the same signed source incidence periods."""

import argparse
import json

from bench_incidence_directory import information,source_batches
from check_catalog_splice_source import collect
from check_weighted_incidence_treap import OUT,static_huffman
from incidence_weighted_finger_bound import registered_or_birth_ids
from periodic_huffmht_control import heaviest_static,ratio_hmt,run_huff


def run(case):
    rows,_,dates,labels,authorized,_,source_credit=collect(case)
    frames=source_batches(rows,labels,dates)
    assert frames==source_batches(rows,authorized,dates)
    periods=(1,16,500)
    return dict(case=case,raw=len(rows),source=source_credit,distribution=information(frames),
        huffmht_periodic=[run_huff(frames,d) for d in periods],hmt_ratio=ratio_hmt(frames),
        clairvoyant_huffman=static_huffman(frames),clairvoyant_traffic=heaviest_static(frames),
        weighted_finger={k:registered_or_birth_ids(frames,known=v)
                         for k,v in [('registered',True),('growing',False)]},
        guarantees='HMT prior membership of positive values under a trusted root. No native proof here of absence or old-root source migration; original batch list is locally authenticated. Exact counts/candidate scans replace CMS/cache. Each Ethereum period represented by one original issuance.')


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+')
    args=cli.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    for case in args.cases:
        d=run(case)
        (OUT/(case+'-hmt.json')).write_text(json.dumps(d,indent=2)+'\n')
        print(case,d['distribution']['incidences'],d['hmt_ratio']['native_forks'],d['hmt_ratio']['calendar'],flush=True)
