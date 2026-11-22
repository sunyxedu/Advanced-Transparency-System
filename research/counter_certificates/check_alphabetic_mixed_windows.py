"""Verify global gaps and old positive windows through different authenticated roots of one source."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import alphabetic_mixed_windows as split
import alphabetic_source as source
import check_shared_window_service as controls
import check_scaled_go_trace as large
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import rank_envelope_batch as rank
from scaled_go_direct_source import original
from scaled_go_rank_control import group_queries
import shared_window_codec as wire
from shared_window_service import read_questions


def small(case,folder):
    s=controls.open128(case)
    archive=source.Publisher(s,minimize_menu=True)
    dossier=folder/'compact'
    image=(dossier/'alphabetic_source.id').read_text().strip()
    raw=(dossier/case/'receipt').read_bytes()
    report={}
    for name,(ids,other) in controls.workloads(s,case).items():
        q=([s.requests['ordinary'][i] for i in ids] if ids is not None else
           [[*r[:-1],s.views['ordinary'][r[0]].mapping] for r in other])
        truth=tuple(controls.wanted(s,q))
        result={}
        for kind in ('ordinary','grouped'):
            qs=q if kind=='ordinary' else [[*r[:-1],s.views[kind][r[0]].root] for r in q]
            journal=verified_journal(s.host,s.images[kind],s.receipts[kind])
            verified=source.join_claims(kind,s.trust,s.images[kind],journal,(dossier/case/'expected').read_bytes(),s.signature,s.notes)
            context=caps.encode([raw,source.compact_claim(kind,s.sources[kind],qs),s.signature])
            prices={}
            for label,variant in [('unit',None),*((str(i),i) for i in range(len(archive.menu.ids)))]:
                packet,_=split.build(s,archive,kind,qs,layout_index=variant)
                physical,_=wire.encode(packet)
                decoded=wire.decode(physical)
                assert source.read(kind,verified,qs,decoded)[0]==truth
                assert source.cold(kind,s.trust,image,s.images[kind],s.host,s.notes,qs,context,decoded)[0]==truth
                if decoded[0].startswith(b"ASsplit"):
                    bad=[*decoded]
                    bad[2]=bytes(len(bad[2]))
                    try:
                        source.read(kind,verified,qs,bad)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError('unproved global absence')
                prices[label]=dict(cold=len(context)+len(physical),transport=len(physical),wire=decoded[0].decode())
            result[kind]=prices
        report[name]=result
    return report


def full(folder):
    src=Path('tmp/go-scaled-direct-2026-11-22')
    rows,tree,labels,_,views,_,_=large.build(src,save=False)
    trust=original()[0]
    verified=json.loads((folder/'large'/'summary.json').read_text())['indices']
    qs={name:read_questions(wire.decode((src/name/'request').read_bytes()))
        for name in ('certified-128-dense','previous-210','mixed-256','tip-single')}
    output={}
    for sid,report in verified.items():
        i=int(sid)
        archive=source.Publisher(SimpleNamespace(trust=trust,views={'ordinary':[views[j] for j in range(i+1)]},raw=rows,labels=labels))
        c=views[i]
        fixed=archive.directory.root()
        weighted=source.weighted_keys.root(archive.weighted)
        assert fixed.hex()==report['balanced_root'] and weighted.hex()==report['alphabetic_root']
        values={}
        for name,q in qs.items():
            if max(v[1] for v in q)>c.size:
                continue
            jobs,pins,normal=group_queries(views,i,q)
            queries={route(k).to_bytes(32,'big'):v for k,v in jobs.items()}
            active=sum(int.from_bytes(k,'big') in archive.roots for k in queries)
            if active==0 or active==len(queries):
                values[name]=dict(present=active,keys=len(queries))
                continue
            bits,negative,positive=split.edges(archive,queries)
            proof,stats=source.history_proof(tree.at(c.size),rows,archive,queries,pins,rank.Tariff())
            physical,_=wire.encode([b"ASmixW02",i,bits,negative,positive,proof])
            _,cover,bitmap,a,b,body=wire.decode(physical)
            assert cover==i
            actual,work=split.read_proof(c.size,len(archive.keys),fixed,weighted,queries,pins,bitmap,a,b,body)
            answers=[actual[route(key).to_bytes(32,'big'),n,lo,hi,last] for key,n,lo,hi,last in normal]
            gold=caps.decode((src/name/'golden').read_bytes())
            assert all(sha256(caps.encode(ans)).digest()==h for ans,h in zip(answers,gold,strict=True))
            assert stats['cost']==work['bytes']-work['table_bytes']
            values[name]=dict(present=active,keys=len(queries),transport=len(physical),absence=len(a),positive=len(b))
        output[sid]=values
    return output


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('folder',type=Path)
    a=p.parse_args()
    print(json.dumps(full(a.folder) if a.case=='large' else small(a.case,a.folder),sort_keys=True))
