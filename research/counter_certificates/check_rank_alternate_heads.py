"""Authenticate alternate native layouts through the original signed multi-key history response."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import ackermann_peak_log as adaptive
import banded_peak_log as banded
import check_shared_window_service as controls
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from optimal_peak_phase import OptimalLayout
import rank_batch_service as directory
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
import rank_source_windows as mapper
import shared_manifest_source as sources
import shared_window_codec as transport


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("accepted inconsistent original or alternate head")


def terminals():
    width=13
    records=[bytes([i]) for i in range(width)]
    regular=banded.Log(banded.Layout())
    reversed_groups=banded.Log(banded.Layout(tuple(range(8)),True))
    for record in records:
        regular.append(record)
        reversed_groups.append(record)
    cut=regular.tree.at(width)
    pins={width:cut.root}
    heads=[(width,reversed_groups.layout,reversed_groups.root)]
    native=[(width,regular.layout,cut.root)]
    args=(cut,{},{},{},pins,records)
    plain,_=inferred.encode(*args)
    assert plain==inferred.encode(*args,alternate_heads=native)[0]
    assert inferred.read(width,{},{},pins,plain,alternate_heads=native)[0]=={}
    wrong_native=[(width,regular.layout,reversed_groups.root)]
    reject(lambda:inferred.read(width,{},{},pins,plain,alternate_heads=wrong_native))
    proof,cost=inferred.encode(*args,joint.Tariff(1,7),alternate_heads=heads)
    answer,spent=inferred.read(width,{},{},pins,proof,alternate_heads=heads)
    assert not answer and cost["cost"]==len(proof)+7*spent["hashes"] and len(proof)-len(plain)==96
    reject(lambda:inferred.read(width,{},{},pins,plain,alternate_heads=heads))
    reject(lambda:inferred.read(width,{},{},pins,proof,alternate_heads=[(width-1,regular.layout,cut.root)]))
    return dict(ragged_without_claim=len(plain),ragged_checked=len(proof),hashes=spent["hashes"])


def signed(case,phase_optimal=False):
    s=controls.open128(case)
    layout=OptimalLayout() if phase_optimal else adaptive.Layout(24)
    alt=adaptive.Log(layout)
    roots=[TreeHash.empty]+[alt.append(record) for record in s.raw]
    q=s.requests["ordinary"]
    truth=tuple(controls.wanted(s,q))
    golden=controls.load(s.graph,"answers")
    assert all(sha256(caps.encode(a)).digest()==h for a,h in zip(truth,golden,strict=True))
    sizes=sorted({r[1] for r in q})
    heads=[(size,layout,roots[size]) for size in sizes]
    changed=[size for size in sizes if roots[size]!=s.tree.at(size).root]
    assert changed and len(s.raw) in sizes
    altered=[*heads]
    i=sizes.index(changed[-1])
    altered[i]=(sizes[i],layout,s.tree.at(sizes[i]).root)

    certificate=s.receipts["ordinary"].read_bytes()
    raw,price=directory.build(s,q,alternate_heads=heads)
    original=directory.build(s,q)[0]
    assert raw==original
    packet=caps.encode([b"RBcold01",certificate,s.signature,raw])
    reply,ordinary=directory.cold(s.trust,s.images["ordinary"],s.host,s.notes,q,packet,alternate_heads=heads)
    expected=directory.read(s.sources["ordinary"],q,original)[1]["hashes"]
    assert reply==truth and ordinary["hashes"]==expected+price["layout_hashes"]
    reject(lambda:directory.read(s.sources["ordinary"],q,raw,alternate_heads=altered))
    directory_bytes=len(caps.encode([certificate,s.signature]))+len(transport.encode(caps.decode(raw))[0])

    file=Path("tmp/recursive-source-2026-11-20")/("source-"+case)/str(len(s.views["ordinary"])-1)/"source.receipt"
    source=sources.authenticate(s.trust,file,s.host)
    body,quoted=mapper.build(s,q,alternate_heads=heads)
    assert body==mapper.build(s,q)[0]
    sealed=caps.encode([b"RCorig01",file.read_bytes(),s.signature,body])
    for kind in ("ordinary","grouped"):
        questions=q if kind=="ordinary" else [[*r[:-1],s.views[kind][r[0]].root] for r in q]
        answers,used=mapper.cold(kind,s.trust,s.host,s.notes,questions,sealed,alternate_heads=heads)
        native=mapper.read(kind,source,s.signature,questions,body,s.notes)[1]["hashes"]
        assert answers==truth and used["hashes"]==native+quoted["layout_hashes"]
        reject(lambda:mapper.read(kind,source,s.signature,questions,body,s.notes,alternate_heads=altered))
    return dict(queries=len(q),source_prefix=len(s.raw),signed_size=s.sources["ordinary"][2],raw_pins=len(sizes),
                different_roots=len(changed),example=dict(size=changed[-1],value=roots[changed[-1]].hex()),
                additional_response_bytes=0,extra_internal_hashes=quoted["layout_hashes"],
                ordinary_directory_cold=directory_bytes,
                mapper_cold=len(caps.encode([file.read_bytes(),s.signature]))+len(transport.encode(body)[0]))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("small","go","sabre"))
    p.add_argument("--phase-optimal",action="store_true")
    args=p.parse_args()
    print(json.dumps(terminals() if args.case=="small" else signed(args.case,args.phase_optimal),sort_keys=True))
