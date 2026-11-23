"""Run a matched native source witness with public islands and in-place returned originals."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from build_raw_gap_guest import run as guest
from check_raw_gap_service import prim
from check_scaled_partial_raw import origin
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from partial_raw_gap_service import prepare
from partial_wasm_guard import ROOT
from raw_span_projection import SpanBook,parse_span


def batch(n,budget,limit):
    base=ROOT/('sabre'+str(n));original=base/('p'+str(budget))
    if n==464:
        _,s,_=prim('sabre',n);rows=s.raw;source=base/('b'+str(budget));dates=[v.size for v in s.views['ordinary'][1:]]
    else:
        _,rows,_,_=origin(n);source=original
        dates=caps.decode((original/'ordinary-sparse'/'dates').read_bytes())
    schedule=caps.decode((source/'schedule').read_bytes())
    book=SpanBook(rows,schedule,dates,limit)
    return rows,dates,original,base/('span'+str(limit)+'-'+str(budget)),book


def make(n,budget,limit):
    rows,dates,original,area,book=batch(n,budget,limit);area.mkdir(exist_ok=True)
    (area/'native.job').write_bytes(book.job);(area/'native.journal').write_bytes(book.journal)
    h=sum(sum(s[::2]) for g in book.groups for _,s in g)
    b=sum(sum(s[1::2]) for g in book.groups for _,s in g)
    print(n,h,b,len(book.terms),book.tree.count,flush=True)


def deliver(n,budget,limit):
    rows,dates,original,area,book=batch(n,budget,limit)
    assert book.journal==(area/'native.verified').read_bytes()
    receipt=(area/'native.receipt').read_bytes()
    stats={}
    for name,baseline in json.loads((original/'packets.json').read_bytes()).items():
        cur=original/name;dst=area/name;dst.mkdir(exist_ok=True)
        old=transport((cur/'warm').read_bytes());end=len(old[2]);dc=old[-1]
        # Exactly the returned rows which need any hidden bytes. A fully known row
        # already has the identical encoded data under both modes.
        positions={i for i,_ in old[6]}
        obj=book.delivery(rows,end,positions,dc,old[1],receipt);cold,cm=best_transport(obj)
        obj[3]=b'';warm,wm=best_transport(obj)
        for f in ('dates','req','expected','raw-control'):(dst/f).write_bytes((cur/f).read_bytes())
        (dst/'wire').write_bytes(cold);(dst/'warm').write_bytes(warm)
        stats[name]=dict(baseline,cold_bytes=len(cold),warm_bytes=len(warm),compressed=cm,warm_codec=wm,
                         receipt_bytes=len(receipt),membership_hashes=len(obj[5])//32)
    (area/'packets.json').write_text(json.dumps(stats,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('make','prove','deliver','check'))
    p.add_argument('n',type=int);p.add_argument('budget',type=int);p.add_argument('--merge',type=int,default=1<<26)
    a=p.parse_args();n=a.n;limit=a.merge;budget=a.budget
    if a.action=='make':make(n,budget,limit)
    if a.action=='prove':
        job=ROOT/('sabre'+str(n))/('span'+str(limit)+'-'+str(budget))/'native.job'
        for step in ('execute','prove','verify'):guest(job,step,spans=True)
    if a.action=='deliver':deliver(n,budget,limit)
    if a.action=='check':
        from check_raw_gap_service import verify
        verify('sabre',n,budget,spans=limit,sparse=True)
