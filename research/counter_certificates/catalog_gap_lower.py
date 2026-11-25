"""Count genuine mandatory adjacency terms of every issued catalogue from only its source order."""

import argparse
import json

from catalog_splice_epoch import peak_sizes
from catalog_splice_storage import COMMON
from check_catalog_splice_source import OUT
from check_matched_vindex_pages import save_report
from packed_digit_runs import require
from vindex_dated_storage import _Sections


def count(chronological,dates):
    """An issued dyadic catalogue charges a gap only at its first common issued peak."""
    seen = set()
    catalogues = set()
    total = 0
    for n in dates:
        a = 0
        for size in peak_sizes(n):
            if (a,size) not in catalogues:
                catalogues.add((a,size))
                seq = sorted(chronological[a:a+size])
                seen.update(zip(seq,seq[1:]))
                total += size-1
            a += size
    return dict(rows=len(chronological),keys=len({k for k,_ in chronological}),catalogues=len(catalogues),
                different_adjacencies=len(seen),naive_internal_terms=total)


def read(case):
    folder = OUT/case
    src = _Sections(folder/'common',(COMMON,),mapped=True,meter=False)
    try:
        points = [(src.number('keys',i),src.number('positions',i)) for i in range(src.config[0])]
        dates = [src.number('occ_dates',i) for i in range(src.tables['occ_dates'][2])]
    finally:
        src.close()
    price = count(points,dates)
    lower = price['different_adjacencies']
    rows = {}
    for path in folder.glob('published-*.json'):
        rep = json.loads(path.read_bytes())
        n = rep['nodes']
        require(n >= lower,'impossible materialized native history below its distinct adjacency lower')
        if rep['mode'] == 'published-splice':
            require(n == rep['audits']['joins'],'retired node reappeared in an issued coarsest catalogue')
        rows[rep['mode']] = dict(proper_rows=n,ratio=n/max(1,lower))
    for path in (folder/'retained').glob('*.json'):
        rep = json.loads(path.read_bytes())
        n = rep['retained_nodes']
        require(n >= lower,'an authenticated retained directory lacks a mandatory gap')
        rows['retained-'+rep['mode']] = dict(proper_rows=n,ratio=n/max(1,lower))
    require(rows,'missing genuinely published directories')
    results = dict(**price,physical_layouts=rows)
    save_report(folder/'mandatory-adjacencies.json',results)
    return results


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case')
    args = p.parse_args()
    r = read(args.case)
    print(args.case,r['different_adjacencies'],r['physical_layouts'].get('published-splice'))
