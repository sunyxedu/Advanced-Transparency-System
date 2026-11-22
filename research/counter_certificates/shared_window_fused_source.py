"""Use the existing fused Sabre mapper/catalogue receipt and open only demanded, consecutive real epochs."""

from pathlib import Path
import json
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import block_catalogue as cat
from check_shared_window_service import open128, wanted
from check_shared_window_tree_source import data_frames, grouped_jobs, query_packet, table
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
import fork_checkpoint as fork
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as ranked
from rfc_catalog_query import consistency_path, verify_consistency
import shared_issuance_cover as issuances
import shared_window_codec as codec
import shared_window_service as windows
import shared_window_tree_source as source_tree


def original_calendar(data):
    r=Reader(data)
    end,cuts=0,[]
    while True:
        size=r.number(4)
        require(r.number(4)==0,"unsupported source-frame padding")
        frame=r.take(size)
        require(frame[:8]==b"CPCLASS1" and int.from_bytes(frame[8:16],"big")==end,"disconnected original fused input")
        count=int.from_bytes(frame[16:20],"little")
        require(count and count<=1<<20,"invalid original source frame")
        end+=count
        cuts.append(end)
        more=r.number(1)
        require(more<=1,"invalid fused continuation flag")
        if not more:
            break
    r.done()
    return cuts


def endpoint(policy, journal, peaks):
    require(len(journal)==209 and journal[:48]==b"CPSCAT01CPCARRY1"+policy
            and journal[92:133]==b"CPCAT001"+policy+b"\x0b", "different fused source program or journal")
    n=int.from_bytes(journal[48:56],"big")
    epochs=int.from_bytes(journal[56:60],"big")
    require(n and epochs and journal[133:141]==n.to_bytes(8,"big") and journal[205:]==epochs.to_bytes(4,"big"),
            "different source and catalogue endpoints")
    root=cat.original_root(n,journal[141:173],tuple(peaks))
    return n,epochs,root,journal[173:205]


def eligible_ranges(selected):
    windows=ranked.Windows((i,i+1) for i,wanted in enumerate(selected) if wanted)
    return zip(windows.starts,windows.ends)


def make(archive,groups,data,q,truth):
    query,needed,_=query_packet("routed-v1",groups,data.tree,data.raw,q,truth)
    spans=[]
    for a,b in eligible_ranges(needed):
        records=[[archive.records[i].wire(),query[1][i]] for i in range(a,b)]
        spans.append([a,records,archive.open_range(a,b)])
    return [b"SWfused1",spans,query[2]]


def read(n,epochs,raw,root,q,packet):
    require(type(packet) is list and len(packet)==3 and packet[0]==b"SWfused1" and type(packet[1]) is list,
            "invalid fused catalogue query")
    jobs,pins=grouped_jobs(q)
    require(pins.setdefault(n,raw)==raw,"incompatible genuine raw pin")
    keys=sorted(jobs)
    claimed,payloads=table(packet[2],keys,n)
    demands={k:ranked.Demand(jobs[k],claimed[k],pins).windows for k in keys}
    forests={k:[] for k in keys}
    intervals={k:[] for k in keys}
    end=last_pos=0
    for span in packet[1]:
        require(type(span) is list and len(span)==3,"invalid source epoch scope")
        first,items,path=span
        require(type(first) is int and end<=first<epochs and type(items) is list and items and first+len(items)<=epochs
                and all(type(v) is list and len(v)==2 for v in items), "overlapping or out-of-range original epochs")
        records=[cat.Record.decode(v[0]) for v in items]
        cat.read_range(epochs,root,first,records,path)
        previous=None
        for i,(rec,item) in enumerate(zip(records,items,strict=True),first):
            stop=rec.base+rec.count
            require(rec.epoch==i+1 and last_pos<=rec.base<stop<=n and (previous is None or previous==rec.base),
                    "invalid source ordering")
            requested=[k for k in keys if demands[k].count(rec.base,stop)]
            require(requested,"unrequested fused source epoch")
            rows=source_tree.read("routed-v1",rec.base,rec.count,rec.keys,rec.mapping,requested,claimed,payloads,item[1])
            for k in requested:
                intervals[k].append((rec.base,stop))
                if k in rows:
                    forests[k].append(rows[k])
            previous=last_pos=stop
        end=first+len(items)
    for k in keys:
        seen=ranked.Windows(intervals[k])
        for a,b in zip(demands[k].starts,demands[k].ends,strict=True):
            require(seen.count(a,b)==b-a, "missing a source block that could change a historical answer")
    results,_=ranked.read(n,forests,jobs,pins,packet[2])
    return [results[k,t,lo,hi,last] for _,t,_,k,lo,hi,last,_ in q]


def accept(trust, image, host, sumdb, request_wire, source_wire, query_wire, *, original_kind=None, original_image=None):
    """Cold validation accepts only the pinned executable identities and supplied request/source/query bytes."""
    q=windows.read_questions(codec.decode(request_wire))
    context=caps.decode(source_wire)
    require(type(context) is list and len(context)==(3 if original_kind is None else 6),"wrong fused trust context")
    if original_kind is None:
        receipt,signed,peaks=context
    else:
        old,signed,receipt,peaks,link,certs=context
        source=windows.original_source(original_kind,trust,original_image,host,sumdb,caps.encode([old,signed]))
    require(type(receipt) is bytes and type(peaks) is list,"malformed source or raw forest")
    with TemporaryDirectory() as temp:
        file=Path(temp)/"fused.receipt"
        file.write_bytes(receipt)
        journal=verified_journal(host,image,file)
    n,epochs,raw,root=endpoint(trust.policy,journal,peaks)
    if original_kind is None:
        signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=raw),sumdb)
        for i,t,_,_,lo,hi,_,pinned in q:
            require(i==epochs and pinned==root and lo<=hi<=t<=n,"different requested source-native covering head")
    else:
        ids=sorted({r[0] for r in q}|{source[1].index})
        views=issuances.verify(source,ids,certs)
        windows.checked_requests(original_kind,q,source,views)
        size,approved,_=windows.release(original_kind,views[source[1].index])
        verify_consistency(n,size,raw,approved,tuple(link))
    return read(n,epochs,raw,root,q,codec.decode(query_wire))


def run(out):
    data=open128("sabre")
    old=Path("tmp/recursive-source-2026-11-20")
    folder=old/"fused-sabre32"
    receipt=folder/"catalogue.receipt"
    image=(old/"ct-catalogue-source/source.id").read_text().strip()
    journal=verified_journal(data.host,image,receipt)
    cuts=original_calendar((folder/"session.input").read_bytes())
    groups,frames,trees=data_frames("routed-v1",data.trust.policy,data.tree,data.raw,data.labels,cuts)
    archive=cat.Catalogue(data.trust.policy)
    for m,nodes,g in zip(frames,trees,groups,strict=True):
        archive.append(m,nodes)
        require(archive.records[-1].mapping==g.root,"different original fused group map")
    expect=b"CPSCAT01"+fork.source_journal(data.trust.policy,cuts[-1],len(cuts),archive.chain)+archive.journal()
    require(journal==expect,"different original fused raw computation")
    peaks=[h for _,h,_ in archive.peaks]
    n,epochs,raw,root=endpoint(data.trust.policy,journal,peaks)
    require(cuts[-1]==n==32 and len(cuts)==epochs==25 and raw==data.tree.at(n).root,"different fused source prefix")
    signed=list(data.signature)
    signed[3]=consistency_path(data.tree.at(signed[1]),n)
    signed_size,_=signed_link(data.trust.origin,signed,SimpleNamespace(size=n,raw=raw),data.notes)
    bare=caps.encode([receipt.read_bytes(),signed,peaks])
    out.mkdir(parents=True,exist_ok=True)
    (out/"source.cbor").write_bytes(bare)
    original_ids=[i for i,v in enumerate(data.requests["ordinary"]) if v[1]<=n]
    selected={"one":original_ids[1137:1138],"sparse32":original_ids[13::max(1,len(original_ids)//32)][:32],
              "dense":original_ids}
    metrics={}
    for workload,ids in selected.items():
        original_q=[data.requests["ordinary"][i] for i in ids]
        expected=wanted(data,original_q)
        typed=[[epochs,*v[1:7],root] for v in original_q]
        packet=make(archive,groups,data,typed,expected)
        wire,options=codec.encode(packet)
        questions=codec.encode(windows.pack_questions(typed))[0]
        (out/(workload+"-request")).write_bytes(questions)
        require(accept(data.trust,image,data.host,data.notes,questions,bare,wire)==expected,
                "incorrect fused source-native result")
        extra={}
        for k in ("ordinary","grouped"):
            q=[data.requests[k][i] for i in ids]
            vi=sorted({v[0] for v in q}|{data.sources[k][1].index})
            issued=data.catalogues[k].prove(vi)
            verified=issuances.verify(data.sources[k],vi,issued)
            windows.checked_requests(k,q,data.sources[k],verified)
            maximum,credential,_=windows.release(k,verified[data.sources[k][1].index])
            shared=consistency_path(data.tree.at(maximum),n)
            verify_consistency(n,maximum,raw,credential,shared)
            # The original's genuine emitted catalogue now authenticates the old auxiliary heads. Its signature
            # is shared once, and the original raw size n is attached to that covering head.
            context=caps.encode([data.receipts[k].read_bytes(),data.signature,receipt.read_bytes(),peaks,shared,issued])
            qwire=codec.encode(windows.pack_questions(q))[0]
            (out/(k+"-"+workload+"-request")).write_bytes(qwire)
            (out/(k+"-"+workload+"-source")).write_bytes(context)
            require(accept(data.trust,image,data.host,data.notes,qwire,context,wire,original_kind=k,
                           original_image=data.images[k])==wanted(data,q),
                    "incorrect fused result under original auxiliary pins")
            extra[k]=dict(additional_issued_view_bytes=len(issued),cold_response=len(context)+len(wire),
                          request_bytes=len(qwire))
        (out/workload).write_bytes(wire)
        metrics[workload]=dict(queries=len(ids),query_wire=len(wire),source_native_cold=len(bare)+len(wire),request_bytes=len(questions),
                              transport=options,selected_source_epochs=sum(len(v[1]) for v in packet[1]),
                              old_auxiliary=extra)
    result=dict(real_fused_image=image,source_receipt=receipt.stat().st_size,external_signed_size=signed_size,
                source_native_cold_context=len(bare),original_prefix=n,actual_epochs=epochs,calendar=cuts,results=metrics)
    (out/"fused.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


if __name__=="__main__":
    import sys
    result=run(Path(sys.argv[1]))
    print({k:v["source_native_cold"] for k,v in result["results"].items()})
