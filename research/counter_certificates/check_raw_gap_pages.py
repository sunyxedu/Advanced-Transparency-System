"""Prove batched native compression transitions and compare the identical signed historical queries."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from build_raw_gap_guest import run as guest
from check_raw_gap_service import prim,pack_cases
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from partial_raw_gap_service import prepare
from partial_wasm_guard import ROOT
from raw_gap_pages import Pages


def build(case,n,budget):
    home,s,_=prim(case,n);old=home/('b'+str(budget));area=home/('p'+str(budget));area.mkdir(exist_ok=True)
    schedule=caps.decode((old/'schedule').read_bytes())
    packets,job,journal,tree,blocks=prepare(s.raw,schedule)
    dates=[v.size for v in s.views['ordinary'][1:]]
    pages=Pages(packets,job,dates)
    (area/'native.job').write_bytes(pages.job);(area/'native.journal').write_bytes(pages.journal)
    (area/'page-counts.json').write_text(json.dumps(pages.ends)+'\n')
    print(n,blocks,tree.count,pages.tree.count,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('make','prove','pack'))
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('budget',type=int)
    a=p.parse_args()
    if a.action=='make':build(a.case,a.n,a.budget)
    elif a.action=='prove':
        job=ROOT/(a.case+str(a.n))/('p'+str(a.budget))/'native.job'
        for step in ('execute','prove','verify'):guest(job,step,pages=True)
    else:pack_cases(a.case,a.n,a.budget,pages=True)
