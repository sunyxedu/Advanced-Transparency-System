"""Compare complete historical responses at genuinely sealed larger original BI and BG2 releases."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_extension_crossover import brotli_bytes
from check_shared_window_service import wanted
from check_signed_projection import load
import external_prefix_caps as caps
from original_extension_indexes import build_case
import rank_batch_service as binary
import rank_source_windows as source
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as head
import shared_window_service as views


def questions(data, kind, many):
    frequency=Counter(key for names in data.labels for key in set(names))
    recent={key for names in data.labels[-16:] for key in names}
    rare=min(recent,key=lambda k:(frequency[k],k))
    key=max(sorted(frequency),key=frequency.get) if many else rare
    suffixes=(key,b"unregistered-original-case-key") if not many else (key,)
    assert suffixes[-1] not in frequency or many
    req=[]
    for epoch,view in enumerate(data.views[kind]):
        n,raw,aux=views.release(kind,view)
        for selected in suffixes:
            lo=0 if many else max(0,n-16)
            req.append([epoch,n,raw,selected,lo,n,not many,aux])
    return req


def native(data,kind,qs):
    if kind=="ordinary":
        body,_=binary.build(data,qs)
        return [b"RBcold01",data.receipts[kind].read_bytes(),data.signature,body]
    archive=data.grouped
    producer=views.Prover(kind,data.sources[kind],archive,data.views[kind],data.catalogues[kind],
                          data.tree,data.raw,data.labels)
    selections={}
    terminal=len(data.views[kind])-1
    for key in {q[3] for q in qs}:
        spans=[(q[4],q[5],q[6]) for q in qs if q[3]==key and q[4]<q[5]]
        # Deduplicate identical bands and combine complete windows rooted in the same terminal view.
        if spans and all(lo==0 and not latest for lo,_,latest in spans):
            spans=[(0,max(hi for _,hi,_ in spans),False)]
        selections[key]=[producer.band(terminal,key,lo,hi,latest) for lo,hi,latest in sorted(set(spans))]
    return [b"GXcold01",data.receipts[kind].read_bytes(),data.signature,producer.produce(qs,selections)]


def cold(data,kind,qs,value):
    tag,cert,link,body=value
    if tag==b"RCorig01":
        return source.cold(kind,data.trust,data.host,data.notes,qs,caps.encode(value))[0]
    if tag==b"RBcold01":
        assert kind=="ordinary"
        return binary.cold(data.trust,data.images[kind],data.host,data.notes,qs,caps.encode(value))[0]
    assert tag==b"GXcold01" and kind=="grouped"
    original=views.original_source(kind,data.trust,data.images[kind],data.host,data.notes,caps.encode([cert,link]))
    return views.verify(kind,original,qs,body)


def checked(data,kind,qs,value,truth):
    tag,certificate,signed,body=value
    fields=[tag,certificate,caps.encode(signed),body]
    standard,_=codec.encode(fields)
    brotli=b"QXbr"+brotli_bytes(caps.encode(fields),compress=True)
    payload=min((standard,brotli),key=len)
    t=perf_counter()
    tag,certificate,encoded,body=(caps.decode(brotli_bytes(payload[4:],compress=False)) if payload[:4]==b"QXbr"
                                  else codec.decode(payload))
    actual=cold(data,kind,qs,[tag,certificate,caps.decode(encoded),body])
    assert tuple(actual)==truth
    return dict(response_bytes=len(payload),standard_bytes=len(standard),brotli_bytes=len(brotli),stock_receipt_bytes=len(value[1]),
                decoded_bytes=len(caps.encode(value)),checked_seconds=perf_counter()-t,
                sha256=sha256(payload).hexdigest())


def compare(case,end,folder,root):
    d=build_case(case,end,folder=folder,root=root)
    calendar=[v.size for v in d.views["ordinary"][1:]]
    link=head.prove(d.trust.origin,d.signature,d.tree,end,d.notes)
    raw,_=genesis.pack(link,d.raw,None)
    encoded=min((b"GRB"+bytes([i])+brotli_bytes(caps.encode([link,genesis.record_tape(d.raw,i),None]),compress=True)
                 for i in range(3)),key=len)
    canonical=genesis.TAG+encoded[3:4]+brotli_bytes(encoded[4:],compress=False)
    assert genesis.unpack(raw,end)==genesis.unpack(canonical,end)
    source_receipt=(folder/case/str(end)/"published"/str(len(calendar))/"source.receipt").read_bytes()
    results={}
    for kind in ("ordinary","grouped"):
        variants={}
        for many in (False,True):
            qs=questions(d,kind,many)
            truth=tuple(wanted(d,qs))
            qs_wire,_=codec.encode(views.pack_questions(qs))
            decoded=views.read_questions(codec.decode(qs_wire))
            assert decoded==qs
            start=perf_counter()
            raw_answer,_=genesis.read(d.trust,kind,calendar,decoded,canonical,d.reader,d.wasm,d.notes,transport_batch=256)
            raw_seconds=perf_counter()-start
            assert tuple(raw_answer)==truth and any(ans for q,ans in zip(qs,truth,strict=True) if q[1]==end)
            # The underlying CARRY opening format selects the same native occurrences for either role.
            body,_=source.build(d,decoded)
            source_value=[b"RCorig01",source_receipt,d.signature,body]
            compared={"original_directory":checked(d,kind,decoded,native(d,kind,decoded),truth),
                      "original_carry":checked(d,kind,decoded,source_value,truth)}
            variants["complete_popular" if many else "rare_latest_and_absence"]=dict(
                proofs=compared,all_held_heads=len(calendar)+1,requests=len(qs),request_bytes=len(qs_wire),
                unique_answer_bytes=sum(map(len,{p:v for answer in truth for p,v in answer}.values())),
                response_occurrences=sum(map(len,truth)),direct_reader_seconds=raw_seconds)
        results[kind]=variants
    return dict(case=case,end=end,calendar=calendar,external_signed_size=d.sources["ordinary"][2],
                direct=dict(installed_wasm_sha256=sha256(d.wasm.read_bytes()).hexdigest(),standard=len(raw),brotli11=len(encoded)),
                profiles=results)


def all_histories(case,end,folder,root):
    d=build_case(case,end,folder=folder,root=root)
    calendar=[v.size for v in d.views["ordinary"][1:]]
    signed=head.prove(d.trust.origin,d.signature,d.tree,end,d.notes)
    direct,_=genesis.pack(signed,d.raw,None)
    original=(folder/case/str(end)/"published"/str(len(calendar))/"source.receipt").read_bytes()
    ordinary=d.requests["ordinary"]
    grouped=d.requests["grouped"]
    assert all(a[:-1]==b[:-1] for a,b in zip(ordinary,grouped,strict=True))
    gold=load(d.graph,"answers")
    body,_=source.build(d,ordinary)
    combined=[b"RCorig01",original,d.signature,body]
    roles={}
    for kind,qs in (("ordinary",ordinary),("grouped",grouped)):
        begin=perf_counter()
        answers=source.cold(kind,d.trust,d.host,d.notes,qs,caps.encode(combined))[0]
        from_source=perf_counter()-begin
        begin=perf_counter()
        replay,_=genesis.read(d.trust,kind,calendar,qs,direct,d.reader,d.wasm,d.notes,transport_batch=256)
        from_genesis=perf_counter()-begin
        assert all(a==b and sha256(caps.encode(a)).digest()==g for a,b,g in zip(answers,replay,gold,strict=True))
        roles[kind]=dict(queries=len(qs),returned_positions=sum(map(len,answers)),raw_pins=len({q[1] for q in qs}),
                         issuance_pins=len({q[0] for q in qs}),distinct_keys=len({q[3] for q in qs}),
                         source_read_seconds=from_source,raw_read_seconds=from_genesis)
    return dict(case=case,size=end,calendar=calendar,actual_signed_size=d.sources["ordinary"][2],
                raw_replay_bytes=len(direct),literal_source_response_bytes=len(caps.encode(combined)),profiles=roles)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("end",type=int)
    p.add_argument("--all-history",action="store_true")
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--root",type=Path,default=Path("tmp"))
    a=p.parse_args()
    action=all_histories if a.all_history else compare
    print(json.dumps(action(a.case,a.end,a.folder,a.root),sort_keys=True))
