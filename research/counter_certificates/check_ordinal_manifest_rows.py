"""Verify original terminal ordinal multiproofs and selective lexical ranges at real prior issuances."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path

from age_hash_forest import Archive, Suite
from check_manifest_row_column import scenarios
from check_shared_issuance_cover import reject
from check_shared_window_service import open128, wanted
import external_prefix_caps as caps
import manifest_row_column as mixed
import ordinal_manifest_rows as ordinal
import shared_manifest_source as original
from shared_window_codec import encode, decode
from shared_window_service import Prover


def forest_tests():
    suite=Suite(bytes(32))
    archive=Archive(suite)
    rows=[]
    tests=0
    for n in range(11):
        if n:
            rows.append(sha256(bytes([n])).digest())
            archive.batch([],rows[-1:])
        for k in range(n+1):
            for selected in combinations(range(n),k):
                leaves={i:rows[i] for i in selected}
                wire=ordinal._frontier(suite,n,leaves,archive.root,head=archive.head)
                ordinal._frontier(suite,n,leaves,archive.root,packet=wire)
                reject(lambda:ordinal._frontier(suite,n,leaves,archive.root,packet=wire+b"x"))
                if selected:
                    bad={**leaves,selected[0]:bytes(32)}
                    reject(lambda:ordinal._frontier(suite,n,bad,archive.root,packet=wire))
                tests+=1
    return tests


def run(name, family, root):
    d=open128(name,temporary=root)
    frames=original.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    source=d.sources["grouped"]
    prover=Prover("grouped",source,d.grouped,d.views["grouped"],d.catalogues["grouped"],d.tree,d.raw,d.labels)
    context=len(caps.encode([d.receipts["grouped"].read_bytes(),d.signature]))
    report={}
    cases=scenarios(d,"grouped",frames,include_all=False,suffix_cohorts=family in ("suffix","isolated"),
                    prefix_cohorts=family=="prefix")
    for label,qs in cases:
        if family=="isolated":
            epoch,length=map(int,label.split("-")[1:])
            qs=qs[:length]
        m=mixed.Menu("grouped",source,prover,frames,qs)
        correct=wanted(d,qs)
        groups={(k,e) for k,e in m.cells if (e,m.routes[k]) in m.group_positions}
        choices={"all":set(m.cells),"present":groups,"missing":set(m.cells)-groups}
        choices.update({f"epoch-{e}":{c for c in m.cells if c[1]==e} for e in m.columns})
        costs={}
        for strategy,cells in choices.items():
            packet=m.ordinal(cells)
            wire,_=encode(packet)
            opened=decode(wire)
            assert mixed.verify("grouped",source,qs,opened,ordered_scope=d.trust.rules().scope)==correct
            costs[strategy]=dict(cold=context+len(wire),transport=len(wire),cells=len(cells))
            if strategy=="all" and cells:
                extra,proof=ordinal.encode(m,cells)
                read=lambda value,scope:ordinal.read(source,m.views,m.names,m.payloads,extra,value,scope)
                result=read(proof,d.trust.rules().scope)
                reject(lambda:read(proof,None))
                reject(lambda:read(proof+b"x",d.trust.rules().scope))
                for j in range(8,len(proof),max(1,len(proof)//9)):
                    changed=proof[:j]+bytes([proof[j]^1])+proof[j+1:]
                    try:
                        other=read(changed,d.trust.rules().scope)
                    except ValueError:
                        continue
                    assert other==result
                for k,e in cells:
                    entry=result[e]
                    if (k,e) in groups:
                        assert m.routes[k] in dict(entry.opened.rows)
                    else:
                        assert entry.excludes(m.names[k])
        if family=="isolated":
            packets={"sparse-ordinals":m.ordinal(m.cells,sparse=True),
                     "sparse-tape":m.source_suffixes({epoch:length}),
                     "all-issued-tape":m.source_suffixes({epoch:length},sparse=False)}
            for strategy,packet in packets.items():
                wire,_=encode(packet)
                assert mixed.verify("grouped",source,qs,decode(wire),ordered_scope=d.trust.rules().scope)==correct
                costs[strategy]=dict(cold=context+len(wire),transport=len(wire),proof=len(packet[-1]))
                if strategy.startswith("sparse"):
                    assert packet[1][0]==[]
                    if epoch>1:
                        changed=decode(wire)
                        bad=bytearray(changed[-1])
                        start=bad.find(b"SWtail02" if strategy=="sparse-tape" else b"SWord001")
                        assert start>=0
                        for j in range(start+16,min(start+70,len(bad)),11):
                            bad[j]^=1
                            changed[-1]=bytes(bad)
                            reject(lambda:mixed.verify("grouped",source,qs,changed,ordered_scope=d.trust.rules().scope))
                            bad[j]^=1
        report[label]=costs
    return dict(context=context,case=name,family=family,results=report)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("forest","sabre","go"))
    p.add_argument("--family",choices=("epoch","prefix","suffix","isolated"),default="suffix")
    p.add_argument("--temporary",type=Path,default=Path("tmp"))
    args=p.parse_args()
    print(json.dumps(forest_tests() if args.case=="forest" else run(args.case,args.family,args.temporary),
                     sort_keys=True))
