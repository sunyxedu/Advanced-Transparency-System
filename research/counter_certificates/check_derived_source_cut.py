"""Derive alternate earlier CARRY journals and verify them against the actual stock issuer and signed raw log."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

import checkpoint_manifest as manifest
from check_extension_crossover import brotli_bytes
from check_source_extension import pinned
from ct_semantic_index import verified_journal
import derived_source_cut as cuts
import external_prefix_caps as caps
import fork_checkpoint as carry
from original_extension_indexes import build_case
from packed_digit_runs import require


def pack(value):
    import zstandard
    data=caps.encode(value)
    return min((b"CU0"+data,b"CU1"+zstandard.ZstdCompressor(level=19).compress(data),
                b"CU2"+brotli_bytes(data,compress=True)),key=len)


def unpack(wire):
    import zstandard
    require(type(wire) is bytes and wire[:3] in (b"CU0",b"CU1",b"CU2"),"invalid prefix envelope")
    data=wire[3:]
    if wire[:3]==b"CU1":
        require(0<=zstandard.frame_content_size(data)<=1<<30,"oversized derived prefix packet")
        data=zstandard.ZstdDecompressor().decompress(data,max_output_size=1<<30,allow_extra_data=False)
    elif wire[:3]==b"CU2":
        data=brotli_bytes(data,compress=False)
    return caps.decode(data)


def read(case,t,packet,root):
    trust,_,host,notes=pinned(case,root)
    (journal,raw,m),(n,h)=cuts.cold(trust,host,notes,t,unpack(packet))
    return dict(cut=t,cumulative_journal=journal.hex(),raw=raw.hex(),signed_size=n,signed_root=h.hex(),
                derived_frame_start=m.base,derived_last_frame_groups=len(m.rows),derived_occurrences=sum(r.count for _,r in m.rows))


def run(case,end,folder,root,target,output):
    d=build_case(case,end,folder=folder,root=root)
    ends=[v.size for v in d.views["ordinary"][1:]]
    receipt=folder/case/str(end)/"published"/str(len(ends))/"source.receipt"
    original=verified_journal(d.host,d.trust.raw_image.hex(),receipt)
    previous=carry.EMPTY_CHAIN
    start=0
    cases=0
    earlier_receipts=[]
    footprints={}
    for epoch,e in enumerate(ends,1):
        for cut in range(start+1,e+1):
            packet=cuts.evidence(d,cut)
            (journal,raw,m),(size,_)=cuts.verify(d.trust,original,d.signature,cut,packet,d.notes)
            local,_=manifest.make(d.trust.policy,start,d.raw[start:cut],d.labels[start:cut])
            expected=carry.source_journal(d.trust.policy,cut,epoch,carry.append(previous,local.statement()))
            assert journal==expected and raw==d.tree.at(cut).root and m==local
            assert size==d.sources["ordinary"][2]
            cases+=1
            if cut in target:
                cold=[b"CPterm01",receipt.read_bytes(),d.signature,packet]
                wire=pack(cold)
                fn=output/f"{case}-{end}-to-{cut}.wire"
                fn.write_bytes(wire)
                t=perf_counter(); result=read(case,cut,wire,root); latency=perf_counter()-t
                assert bytes.fromhex(result["cumulative_journal"])==journal
                candidate=folder/case/str(cut)
                measured=candidate/"measured-from-256.json"
                actual=None
                if measured.exists():
                    native=json.loads(measured.read_text()); assert bytes.fromhex(native["journal"])==journal
                    actual=dict(user_cycles=native["cycles"],segments=native["segments"],
                                already_certified_start=native["old"],native_original_executed=True)
                footprints[cut]=dict(cold_bytes=len(wire),wire_sha256=sha256(wire).hexdigest(),
                                     checked_seconds=latency,original_source_receipt_bytes=receipt.stat().st_size,
                                     posting_split_bytes=len(packet[2]),raw_split_hashes=len(packet[3]),
                                     frame_catalogue_bytes=len(packet[1][epoch-1][3]),witness_bytes=len(caps.encode(packet)),
                                     original_native_measurement=actual,checked_alt_source=result)
        # A pre-existing, separately verified original stock receipt is a cross-check at issued cuts.
        if e<=128:
            old=root/"recursive-source-2026-11-20"/("source-"+case)/str(epoch)/"source.receipt"
        else:
            old=folder/case/str(e)/"published"/str(epoch)/"source.receipt"
        assert verified_journal(d.host,d.trust.raw_image.hex(),old)==journal
        earlier_receipts.append(e)
        previous,start=carry.append(previous,local.statement()),e
    selected=next(q for q in target if q<end)
    good=cuts.evidence(d,selected)
    def reject(v):
        try:
            cuts.verify(d.trust,original,d.signature,selected,v,d.notes)
        except (ValueError,IndexError):
            return
        raise AssertionError("an invalid source derivation was accepted")
    v=deepcopy(good);v[1][0][2][0]=bytes(32);reject(v)
    v=deepcopy(good);v[1][-1][3]=bytes(len(v[1][-1][3]));reject(v)
    v=deepcopy(good);v[2]+=bytes(1);reject(v)
    v=deepcopy(good);v[3].append(None);reject(v)
    if good[2]:
        v=deepcopy(good);v[2]=v[2][:-1]+bytes([v[2][-1]^1]);reject(v)
    return dict(case=case,certified=end,all_normalized_prefixes=cases,previous_stock_issuances=earlier_receipts,
                origin=original.hex(),examples=footprints)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"));p.add_argument("end",type=int)
    p.add_argument("--cut",type=int,action="append",required=True)
    p.add_argument("--read",type=Path);p.add_argument("--root",type=Path,default=Path("tmp"))
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--output",type=Path,default=Path("tmp/source-transition-reuse-2026-11-22"))
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    result=read(a.case,a.cut[0],a.read.read_bytes(),a.root) if a.read else run(a.case,a.end,a.folder,a.root,a.cut,a.output)
    print(json.dumps(result,sort_keys=True))
