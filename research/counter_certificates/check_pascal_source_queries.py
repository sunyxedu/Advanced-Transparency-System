"""Detached Pascal/RFC windows and contiguous rank proofs at the genuine original flat-source cut."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from check_derived_source_cut import pack,unpack
from check_extended_source_queries import questions
from check_shared_window_service import wanted
from check_source_extension import pinned
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from packed_digit_runs import require
import pascal_source_native as source
import shared_window_service as sessions
import snapshot_hash_archive as binary
import snapshot_window_service as old


def reject(job):
    try:job()
    except (ValueError,AssertionError,subprocess.CalledProcessError,IndexError):return
    raise AssertionError("modified native evidence accepted")


def read_range(head,start,stop,body):
    require(type(start) is int and type(stop) is int and 0<=start<stop<=head.count,"bad rank interval")
    require(type(body) is list and len(body)==3 and body[0]==b"BHposit1" and type(body[1]) is list,"incorrect rank proof")
    at=0;points=[];ranks=[]
    for token in body[1]:
        if token==2:continue
        require(type(token) is list and len(token)>=2,"invalid rank frontier")
        if token[0]==0:
            require(type(token[1]) is int and token[1]>0,"bad hidden node size")
            at+=token[1]
        else:
            require(len(token)==4 and token[0]==1 and type(token[1]) is bytes and len(token[1])==32
                    and type(token[2]) is int,"bad opened occurrence")
            ranks.append(at);points.append((int.from_bytes(token[1],"big"),token[2],token[2]+1,False));at+=1
    require(at==head.count and len(ranks)==stop-start and all(x==start+i for i,x in enumerate(ranks)),
            "missing an authenticated position in the requested rank interval")
    return binary.read(head,points,body)


def detached(case,kind,mode,out,original,root,request,response,*,expected_end=None):
    trust,_,host,notes=pinned(case,root)
    native=(root/"horizon-projection-2026-11-21"/("final-binary_issuances.id" if kind=="ordinary" else "final-registered_rows.id")).read_text().strip()
    image=(out/"pascal_source.id").read_text().strip();bh=(original/"approved/flat_sorted_source.id").read_text().strip()
    asked=unpack(request);value=unpack(response)
    require(type(value) is list and len(value) in (3,5) and type(value[0]) is bytes,
            "invalid immutable query response")
    require(type(asked) is list and len(asked)==4 and asked[0]==b"PVasks01" and type(asked[1]) is int and asked[1]>0
            and type(asked[2]) is bytes and len(asked[2])==32 and (expected_end is None or asked[1]==expected_end),
            "incorrect caller-pinned original snapshot")
    end,pin,req=asked[1:]
    def selected(approved):
        require(approved.anchor.last.size==end and sha256(approved.anchor.wire()).digest()==pin,
                "different genuine original source issuance")
    if value[0] in (b"PVwindow",b"PVisrank"):
        require(len(value)==3,"unexpected immutable query fields")
        approved=source.context(kind,trust,image,bh,native,host,notes,value[1],mode)
        selected(approved.original)
        if value[0]==b"PVwindow":return source.read_query(approved,sessions.read_questions(req),value[2])
        require(type(req) is list and len(req)==2,"missing requested rank interval")
        return read_range(approved.head,*req,value[2])
    require(value[0] in (b"BVisrank",b"BVwindow") and len(value)==5,"different historical query message")
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"original.receipt";path.write_bytes(value[1])
        actual=source.flat.cold(kind,trust,bh,path,native,value[2],caps.decode(value[3]),host,notes)
    selected(actual)
    if value[0]==b"BVisrank":
        require(type(req) is list and len(req)==2,"missing requested rank interval")
        return read_range(actual.anchor.last,*req,value[4])
    return old.read(actual,sessions.read_questions(req),value[4])


def exercise(case,end,mode,out,original,root):
    s,m,layout,bh_receipt,bh_image,bh,_,_=source.material(case,end,root,original,mode)
    target=out/(case+str(end)+("-rfc" if mode=="rfc" else ""))
    image=(out/"pascal_source.id").read_text().strip()
    def ask(fields):return pack([b"PVasks01",end,sha256(bh).digest(),fields])
    baseline=binary.Archive()
    for cut,rows in zip(m.cuts[1:],m.records,strict=True):baseline.publish(cut.size,rows)
    sizes={}
    for kind in ("ordinary","grouped"):
        issuer=verified_journal(s.host,s.images[kind],s.receipts[kind])
        ctxt=[b"PVctx001",(target/"receipt").read_bytes(),bh,issuer,caps.encode(s.signature)]
        actual=source.context(kind,s.trust,image,bh_image,s.images[kind],s.host,s.notes,ctxt,mode)
        checks={}
        for name,qs in (("rare",questions(s,kind,False)),("popular",questions(s,kind,True)),("all",s.requests[kind])):
            base=target/(kind+"-"+name)
            req=ask(sessions.pack_questions(qs))
            expected=tuple(wanted(s,qs))
            rows=source.build_query(s,layout,kind,qs)
            proof=pack([b"PVwindow",ctxt,rows])
            # The direct B+ already has an original stock certificate of its own.
            body,_=old.build(s,m,baseline,kind,qs,mode="latest")
            prior=pack([b"BVwindow",bh_receipt.read_bytes(),issuer,caps.encode(s.signature),body])
            start=perf_counter();got=detached(case,kind,mode,out,original,root,req,proof);dt=perf_counter()-start
            assert tuple(got)==expected==tuple(detached(case,kind,mode,out,original,root,req,prior))
            base.with_suffix(".question").write_bytes(req);base.with_suffix(".wire").write_bytes(proof)
            checks[name]=dict(questions=len(qs),positions=sum(map(len,got)),distinct_raw=len({p for a in got for p,_ in a}),
                              request_bytes=len(req),complete_response_bytes=len(proof),original_bplus_response_bytes=len(prior),
                              detached_search_bytes=len(pack(rows)),detached_original_search_bytes=len(pack(body)),
                              immutable_context_bytes=len(pack(ctxt)),
                              fresh_reader_seconds=dt,response_sha256=sha256(proof).hexdigest(),raw_pins=len({q[1] for q in qs}),
                              issuance_pins=len({q[0] for q in qs}))
            if name=="rare":
                wrong=unpack(req);wrong[2]=bytes(32)
                reject(lambda:detached(case,kind,mode,out,original,root,pack(wrong),proof))
                bad=deepcopy(qs);bad[-1][7]=bytes(32);reject(lambda:source.read_query(actual,bad,rows))
                bad=deepcopy(qs);bad[-1][2]=bytes(32);reject(lambda:source.read_query(actual,bad,rows))
                reject(lambda:source.context(kind,s.trust,image,bh_image,s.images[kind],s.host,s.notes,ctxt,
                                             "rfc" if mode=="pascal" else "pascal"))
                for field in (2,3):
                    changed=list(ctxt);changed[field]=changed[field][:-1]+bytes([changed[field][-1]^1])
                    reject(lambda:source.context(kind,s.trust,image,bh_image,s.images[kind],s.host,s.notes,changed,mode))
        hidden,first,last=layout.worst_interval()
        selected=[(k,p,p+1,False) for k,p,_ in layout.rows[first:last]]
        witness=layout.prove(selected,s.raw,positive_only=True)
        assert sum(isinstance(n,list) and n[0]==0 for n in witness[1])==hidden
        req=ask([first,last]);proof=pack([b"PVisrank",ctxt,witness]);base=target/(kind+"-worst")
        result=detached(case,kind,mode,out,original,root,req,proof)
        assert result==tuple(((p,s.raw[p]),) for _,p,_ in layout.rows[first:last])
        reject(lambda:read_range(actual.head,max(0,first-1),last+1,witness))
        base.with_suffix(".question").write_bytes(req);base.with_suffix(".wire").write_bytes(proof)
        checks["worst_rank"]=dict(rank_interval=[first,last],hidden_hashes=hidden,raw_occurrences=last-first,
                                  complete_response_bytes=len(proof))
        # Matched rank ranges let all roots return the very same raw payloads, including each competing extremum.
        common={}
        for criterion in ("pascal","rfc"):
            stand=layout if mode==criterion else source.Layout(layout.rows,mode=criterion)
            _,a,b=stand.worst_interval()
            selected=[(k,p,p+1,False) for k,p,_ in layout.rows[a:b]]
            z=layout.prove(selected,s.raw,positive_only=True)
            old_z=baseline.snapshot(len(m.cuts)-1).prove(selected,s.raw,positive_only=True)
            request=ask([a,b]);packet=pack([b"PVisrank",ctxt,z])
            old_packet=pack([b"BVisrank",bh_receipt.read_bytes(),issuer,caps.encode(s.signature),old_z])
            result=detached(case,kind,mode,out,original,root,request,packet)
            assert result==detached(case,kind,mode,out,original,root,request,old_packet)
            common[criterion]=dict(ranks=[a,b],hidden=sum(isinstance(n,list) and n[0]==0 for n in z[1]),
                                   original_hidden=sum(isinstance(n,list) and n[0]==0 for n in old_z[1]),
                                   complete_response_bytes=len(packet),original_bplus_response_bytes=len(old_packet),
                                   search_bytes=len(pack(z)),original_search_bytes=len(pack(old_z)))
        checks["matched_ranks"]=common
        sizes[kind]=checks
    return dict(case=case,end=end,mode=mode,approved_pascal_or_rfc_image=image,approved_original_flat_image=bh_image,
                original_scope_journal_sha256=sha256(bh).hexdigest(),fixed_postings=layout.count,root=layout.digest.hex(),
                actual_signed_size=s.sources["ordinary"][2],checks=sizes)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("case",choices=("go","sabre"));p.add_argument("end",type=int)
    p.add_argument("--mode",choices=("pascal","rfc"),default="pascal");p.add_argument("--kind",choices=("ordinary","grouped"),default="ordinary")
    p.add_argument("--read",nargs=2,type=Path);p.add_argument("--out",type=Path,default=Path("tmp/pascal-source-2026-11-22"))
    p.add_argument("--original",type=Path,default=Path("tmp/flat-sorted-source-2026-11-22"));p.add_argument("--root",type=Path,default=Path("tmp"));a=p.parse_args()
    if a.read:
        answers=detached(a.case,a.kind,a.mode,a.out,a.original,a.root,*(q.read_bytes() for q in a.read),expected_end=a.end)
        value=dict(questions=len(answers),occurrences=sum(map(len,answers)),answers_sha256=sha256(caps.encode(answers)).hexdigest())
    else:value=exercise(a.case,a.end,a.mode,a.out,a.original,a.root)
    print(json.dumps(value,sort_keys=True))
