"""Reproduce actual original BI/BG2 signatures, native group grafts and complete historical responses."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

import alphabetic_source as service
import check_shared_window_service as previous
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import rank_batch_service as ordinary
import shared_window_codec as transport


def run(s,case,folder,action,weighted=False):
    root=folder/case
    root.mkdir(parents=True,exist_ok=True)
    pub=service.Publisher(s)
    kinds=("ordinary","grouped")
    certified=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in kinds]
    job,expected=pub.job(certified,weighted=weighted)
    (root/"input").write_bytes(job)
    (root/"expected").write_bytes(expected)
    with (root/"execute.log").open("w") as log:
        subprocess.run([s.host,"execute",folder/"alphabetic_source.bin",root/"input",root/"executed",*(s.receipts[k] for k in kinds)],
                       check=True,stdout=log,stderr=log)
    assert (root/"executed").read_bytes()==expected
    if action=="prove":
        with (root/"prove.log").open("w") as log:
            subprocess.run([s.host,"prove",folder/"alphabetic_source.bin",root/"input",root/"receipt","succinct",
                            *(s.receipts[k] for k in kinds)],check=True,stdout=log,stderr=log)
    image=(folder/"alphabetic_source.id").read_text().strip()
    if action!="execute":
        assert verified_journal(s.host,image,root/"receipt")==expected
    report=dict(real_signed_size=s.sources["ordinary"][2],source_prefix=pub.size,distinct_keys=len(pub.keys),
                groups=sum(len(s.grouped.last_positions[k]) for k in pub.keys),graft_hashes=pub.graft_hashes,
                receipt_bytes=None if action=="execute" else (root/"receipt").stat().st_size,sessions={})
    gold=previous.load(s.graph,"answers")
    for name,(ids,other) in previous.workloads(s,case).items():
        q=([s.requests["ordinary"][i] for i in ids] if ids is not None else
           [[*r[:-1],s.views["ordinary"][r[0]].mapping] for r in other])
        truth=tuple(previous.wanted(s,q))
        if ids is not None:
            assert all(sha256(caps.encode(a)).digest()==gold[i] for a,i in zip(truth,ids,strict=True))
        prices={}
        for j,kind in enumerate(kinds):
            requests=q if kind=="ordinary" else [[*r[:-1],s.views[kind][r[0]].root] for r in q]
            source=service.join_claims(kind,s.trust,s.images[kind],certified[j][1],expected,s.signature,s.notes)
            packet,planned=service.build(s,pub,kind,requests,weighted=weighted)
            physical,_=transport.encode(packet)
            decoded=transport.decode(physical)
            returned,stats=service.read(kind,source,requests,decoded)
            assert returned==truth and planned["cost"]==stats["bytes"]-stats["table_bytes"]
            price=dict(transport=len(physical),queries=len(q),directory=len(packet[2]),history_hashes=stats["hashes"])
            if weighted:
                fixed,_=service.build(s,pub,kind,requests)
                wire,_=transport.encode(fixed)
                assert service.read(kind,source,requests,transport.decode(wire))[0]==truth
                price.update(same_receipt_balanced=len(wire),balanced_directory=len(fixed[2]))
            if action!="execute":
                context=caps.encode([(root/"receipt").read_bytes(),certified[j][1],s.signature])
                assert service.cold(kind,s.trust,image,s.images[kind],s.host,s.notes,requests,context,decoded)[0]==truth
                minimal=service.compact_claim(kind,s.sources[kind],requests)
                assert service.expand_claim(kind,s.trust,requests,minimal,expected)==certified[j][1]
                small=caps.encode([(root/"receipt").read_bytes(),minimal,s.signature])
                assert service.cold(kind,s.trust,image,s.images[kind],s.host,s.notes,requests,small,decoded)[0]==truth
                price.update(context=len(context),cold=len(context)+len(physical),compact_context=len(small),
                             compact_cold=len(small)+len(physical),native_claim_bytes=len(minimal))
            if kind=="ordinary":
                comp,_=ordinary.build(s,q)
                wire,_=transport.encode(caps.decode(comp))
                assert ordinary.read(s.sources[kind],q,comp)[0]==truth
                price.update(native_directory_transport=len(wire),native_cold=len(wire)+len(caps.encode([
                    s.receipts[kind].read_bytes(),s.signature])))
            if name=="one":
                corrupt=bytearray(expected)
                corrupt[8+32+8+4+32+32+8+32*weighted]^=1
                different=service.join_claims(kind,s.trust,s.images[kind],certified[j][1],bytes(corrupt),s.signature,s.notes)
                try:
                    service.read(kind,different,requests,decoded)
                except ValueError:
                    pass
                else:
                    raise AssertionError("unbound alphabetic table")
            prices[kind]=price
            (root/(name+"-"+kind+".wire")).write_bytes(physical)
        report["sessions"][name]=prices
    (root/(action+".json")).write_text(json.dumps(report,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("execute","prove","check"))
    p.add_argument("case",choices=("go","sabre"))
    p.add_argument("folder",type=Path)
    p.add_argument("--weighted",action="store_true")
    a=p.parse_args()
    run(previous.open128(a.case),a.case,a.folder,a.action,a.weighted)
