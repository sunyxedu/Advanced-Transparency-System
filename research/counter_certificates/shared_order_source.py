"""Register both occurrence ranks from a genuine CARRY issuer and verify old raw/auxiliary windows."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from ct_balance_log import route
import external_prefix_caps as caps
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
import rank_batch_service as native
import rank_envelope_batch as rfc
import shared_issuance_cover as issued
import shared_manifest_source as carry
from shared_order_frontier import Archive,read
from shared_order_pairs import build as pair_catalogues


def records(manifests,rows):
    require(type(rows) is list,"missing original occurrence catalogue")
    output=[];i=0;previous=-1
    for m in manifests:
        facts={}
        while i<len(rows):
            p,h,keys=rows[i]
            require(type(p) is int and previous<p and type(h) is bytes and len(h)==32 and type(keys) is list
                    and keys==sorted(set(keys)) and keys and all(type(k) is int and 0<=k<1<<256 for k in keys),
                    "malformed source incidence")
            if p>=m.base+m.count:break
            require(m.base<=p,"source group predates release")
            for k in keys:
                peaks=facts.setdefault(k,[0,[]])
                hist.carry(peaks[0],peaks[1],hist.atom(p,h),hist.join)
                peaks[0]+=1;output.append((p,k,h))
            previous=p;i+=1
        made={k:hist.fold(v[1],hist.join) for k,v in facts.items()}
        require(made==dict(m.rows),"a normalized original group lost, added or substituted an occurrence")
    require(i==len(rows),"unissued occurrence")
    return output


def pair(x,y):
    require(x[0]==y[0],"different original rank populations")
    return x[0],sha256(b"SOdual01"+x[0].to_bytes(8,"big")+x[1]+y[1]).digest()


def register(trust,native_image,host,notes,packet):
    require(type(packet) is list and len(packet)==5 and packet[0]==b"SOreg001","wrong two-order issuance")
    _,proof,signed,normalized,catalogue=packet
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"original.receipt";path.write_bytes(proof)
        source=binary.verify_source(trust,native_image,[path],host,signed,notes)
    require(trust.parts[2]==2,"expected the original cumulative CARRY-backed BI issuance")
    end=source[1]
    original=carry.disclose(carry.Carry(trust,end.state.size,end.index,end.vm),signed,normalized,notes)
    require(original.binary[0].scope==source[0].scope and original.binary[1:]==source[1:],
            "normalized releases do not reach the independently verified native issuer")
    data=records(original.manifests,catalogue)
    trees={o:Archive(data,o) for o in ("chronological","keyed","morton")}
    left,right,_=pair_catalogues(trees["morton"],max(1,(len(data)-1).bit_length()))
    return caps.encode([b"SOheld02",bytes.fromhex(native_image),trust.policy,trust.raw_image,source[0].scope,
                        source[1].wire(),source[2],source[3],
                        trees["morton"].root,pair(trees["chronological"].root,trees["keyed"].root),pair(left.root,right.root)])


def authorities(trust,native_image,pin,held):
    require(sha256(held).digest()==pin,"different held rank authorization")
    tag,image,p,r,scope,last,size,outer,*values=caps.decode(held)
    require(tag in (b"SOheld01",b"SOheld02") and len(values)==(2 if tag==b"SOheld01" else 3) and
            (image,p,r,scope)==(bytes.fromhex(native_image),trust.policy,trust.raw_image,trust.rules().scope),
            "wrong source semantics")
    rd=Reader(last);endpoint=binary.Endpoint.parse(rd);rd.done()
    return (trust.rules(),endpoint,size,outer),{k:tuple(v) for k,v in zip(("morton","dual","paired"),values)}


def authority(trust,native_image,pin,held):
    source,roots=authorities(trust,native_image,pin,held)
    return source,roots["morton"],roots["dual"]


def projection(requests):
    return [(1,route(q[3]),q[4],q[5],q[6]) for q in requests]


def prove(source,trees,requests,mode):
    ids=sorted({q[0] for q in requests})
    views={i:source.views["ordinary"][i] for i in ids}
    final=source.sources["ordinary"][1].state
    pins,_=native.requests_at(requests,views,final)
    cuts=rfc._params(final.size,pins);paths=bytearray()
    rfc._raw_packet(source.tree.at(final.size),cuts,(),pins,paths)
    qs=sorted(set(projection(requests)))
    if mode=="morton":
        child=b"";data=trees["morton"].prove(qs,source.raw)
    elif mode=="dual":
        child=trees["chronological"].root[1]
        data=trees["keyed"].prove(qs,source.raw)
    else:
        require(mode=="paired","unknown ranked directory")
        left,right=trees["paired"]
        child=left.root[1];data=right.prove(qs,source.raw)
    return [b"SOquery1",mode,source.catalogues["ordinary"].prove(ids),bytes(paths),child,data]


def receive(trust,native_image,pin,held,requests,packet):
    source,roots=authorities(trust,native_image,pin,held)
    tag,mode,rawviews,rawcuts,other,proof=packet
    require(tag==b"SOquery1" and mode in roots and requests,"wrong rank response")
    ids=sorted({q[0] for q in requests});views=issued.verify(source,ids,rawviews)
    final=source[1].state;pins,_=native.requests_at(requests,views,final)
    rd=Reader(rawcuts)
    rfc._read_raw(final.size,rfc._params(final.size,pins),(),pins,{},rd);rd.done()
    # The alternate root must be a full digest, and its position in the combined anchor is fixed.
    if mode=="morton":
        require(other==b"","unneeded secondary root")
        binding=None;expected=roots[mode]
    else:
        require(type(other) is bytes and len(other)==32,"missing alternate authorized root")
        expected=roots[mode]
        binding=lambda got:pair((expected[0],other),got)
    requests_by_rank=projection(requests);unique=sorted(set(requests_by_rank))
    values,metrics=read(expected,unique,proof,root_binding=binding)
    table=dict(zip(unique,values,strict=True))
    return tuple(table[q] for q in requests_by_rank),dict(metrics,raw_pins=len(pins),old_native_issues=len(ids),
                  signed_size=source[2],rank_queries=len(unique),original_catalogue_bytes=len(rawviews),
                  original_raw_frontier_bytes=len(rawcuts))
