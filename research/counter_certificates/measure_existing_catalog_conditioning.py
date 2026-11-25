"""Apply exactly the same output-derived leaf control to already issued independent flat layouts."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace

from bench_split_native_service import opened
import catalog_output_conditioned as raw_flat
import catalog_returned_runs as compact_runs
from catalog_splice_storage import Archive
from check_catalog_splice_source import OUT as FLAT, collect
from check_matched_vindex_pages import save_report
from check_grouped_catalog_source import ZIP,detached
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from ordered_catalog_receipt import query_packet
from vindex_external_audit import SourceValues


def measure(case,modes=('splice','perfect','patricia','cartesian')):
    rows,tree,dates,labels,_,_,_=collect(case)
    folder=FLAT/case
    counts=Counter(k for group in labels for k in sorted(set(group)))
    names=[counts.most_common(1)[0][0],min(counts,key=lambda k:(counts[k],k)),
           min(counts,key=lambda k:(abs(counts[k]-3),k)),b'!!ats-splice-absent!!']
    selected=sorted({(len(dates)-1)*i//9 for i in range(10)})
    out={}
    for mode in modes:
        stored=folder/(mode+'.audit')
        if not stored.is_file():
            continue
        trust,archive=decode(stored.read_bytes())
        assert trust == decode((folder/(mode+'.trust')).read_bytes())
        signed=[a for a,b in archive]
        ident=sha256(encode([trust[:3],[m for m,_ in signed]])).digest()
        stats=Counter()
        with ExitStack() as st:
            source=opened(st,SourceValues(folder,existing=True))
            bank=opened(st,Archive(folder/'common',folder/(mode+'.rows'),ident,raw_digest=lambda p:source.subroot(p,1)))
            for e in selected:
                t,n=decode(signed[e][0])[4],decode(signed[e][0])[6]
                assert t==dates[e]
                original=SimpleNamespace(n=t,root=tree.at(t).root,subroot=source.subroot)
                for k in dict.fromkeys(names):
                    for lo,hi,last in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)):
                        points=tuple(i for i in range(lo,hi) if k in labels[i])
                        if last:
                            points=points[-1:]
                        raw=[rows[i] for i in points]
                        sides=raw_sides(original,points,dict(zip(points,raw,strict=True))) if points else b''
                        peaks=bank.query().peaks(n)
                        normal=query_packet(peaks,k,lo,hi,latest=last)
                        conditioned=raw_flat.query(peaks,k,lo,hi,points[0] if last and points else None,tuple(map(TreeHash.leaf,raw)))
                        runs=compact_runs.produce(peaks,k,lo,hi,last,points,mode)
                        sizes=[]
                        pinned=[]
                        for name,cut in (('ordinary',normal),('output',conditioned),('runs',runs)):
                            packet=encode([*signed[e],cut,raw,sides])
                            assert detached(trust,(t,k,lo,hi,last),packet)==points
                            spent=len(ZIP.compress(packet))
                            sizes.append(spent)
                            pinned.append(len(ZIP.compress(encode([cut,raw,sides]))) if lo != hi else 0)
                            stats[name]+=spent
                        stats.update(queries=1,minimum=min(sizes),held_minimum=min(pinned),returned=len(points))
        out[mode]=dict(stats)
    return out


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('case')
    cli.add_argument('--modes',nargs='+',default=('splice','perfect','patricia','cartesian'))
    cli.add_argument('--save',type=Path)
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    args=cli.parse_args()
    os.sched_setaffinity(0,{args.core})
    report=measure(args.case,args.modes)
    if args.save:
        save_report(args.save,report)
    print(json.dumps(report,indent=2))
