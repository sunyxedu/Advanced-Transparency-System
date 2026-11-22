"""Verify established original CARRY1 extensions either by a stock receipt or a proved cut plus actual native replay."""

import argparse
import json
from hashlib import sha256
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from time import perf_counter

from check_signed_projection import load
from ct_semantic_index import verified_journal
from detached_graph_read import Trust,signed_link
import external_prefix_caps as caps
import fork_checkpoint as fork
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,fold,push_aligned
import shared_manifest_source as source


def pinned(case,root):
    require(case in ("sabre","go"),"unknown origin")
    trust=Trust(*load(root/"horizon-projection-2026-11-21"/(case+"128"),"trust"))
    old=root/"streaming-source-2026-11-19"/("ct-fork" if case=="sabre" else "go-fork")
    require((old/"source.id").read_text().strip()==trust.raw_image.hex(),"different installed original source image")
    return (trust,old/"checkpoint-fork.compact.bin",root/"ct-semantic-vm-2026-11-18/target/release/ct-semantic-host",
            root/"monotone-graph-2026-11-21/go-note/check")


def table_claim(trust,table,signed,notes):
    """The semantic table is a candidate until the native proof/replay authenticates this exact journal."""
    parts=Reader(table)
    require(trust.parts[2]==2 and parts.take(8)==source.TAG,"wrong original manifest history")
    base=groups=occurrences=0
    peaks=[]
    chain=fork.EMPTY_CHAIN
    rows=set()
    views=[]
    while parts.at<len(parts.data):
        e=len(views)+1
        require(e<1<<trust.bits,"original publication counter exceeds its profile")
        count,terms=parts.number(4),parts.number(4)
        m=source._payload(parts,trust.policy,base,count,terms)
        chain=fork.append(chain,m.statement())
        for w,node in zip(aligned_widths(base,base+count),m.roots,strict=True):
            push_aligned(peaks,w,node)
        base+=count
        groups+=len(m.rows)
        rows.update(k for k,_ in m.rows)
        occurrences+=sum(v.count for _,v in m.rows)
        views.append((e,base,fold(tuple(v for _,v in peaks)),chain))
    parts.done()
    require(views,"missing original source publication")
    raw=views[-1][2]
    n,official=signed_link(trust.origin,signed,SimpleNamespace(size=base,raw=raw),notes)
    journal=fork.source_journal(trust.policy,base,len(views),chain)
    return journal,dict(size=base,epochs=len(views),groups=groups,occurrences=occurrences,distinct_keys=len(rows),raw=raw.hex(),
                        cumulative=chain.hex(),original_signed_size=n,original_signed_root=official.hex()),views


def openings(trust,journal,table,signed,notes):
    expected,stats,views=table_claim(trust,table,signed,notes)
    require(journal==expected,"changed original semantic or chronological source projection")
    return stats,views


def wire(case,end,mode,folder,root,*,fetched=False):
    import zstandard
    trust,program,_,notes=pinned(case,root)
    base=folder/case/str(end)
    archive=folder/"hybrid"/case/str(end)
    if mode=="seal" or not (archive/"normalized").is_file():
        archive=base
    table=(archive/"normalized").read_bytes()
    signed=caps.decode((archive/"signed").read_bytes())
    expected,_,_=table_claim(trust,table,signed,notes)
    if mode=="seal":
        e=int.from_bytes(expected[48:52],"big")
        cert=(base/"published"/str(e)/"source.receipt").read_bytes()
        body=[b"XRseal01",table,signed]
    else:
        h=folder/("hybrid-"+case+str(end))
        cert=(h/"single-prefix.bin").read_bytes()
        body=[b"XRlive01",table,signed,(h/"memory.delta").read_bytes(),(h/"private.tape").read_bytes(),
              program.read_bytes() if fetched else None]
    literal=caps.encode([cert,body])
    data=caps.encode(body)
    opts=[(0,literal)]
    for level in (3,19):
        zip_=zstandard.ZstdCompressor(level=level)
        opts.append((1,zip_.compress(literal)))
        opts.append((2,caps.encode([cert,zip_.compress(data)])))
    chosen,payload=min(opts,key=lambda x:len(x[1]))
    packet=b"XRwire01"+bytes([chosen])+payload
    return packet,dict(transport_bytes=len(packet),literal_bytes=len(literal),mode=chosen,source_evidence=len(cert),
                       normalized=len(table),signature_bytes=len(caps.encode(signed)),installed=not fetched)


def cold(case,packet,folder,root):
    """A receiving process needs its trusted original profile and verifier, not the publisher's VM snapshot."""
    import zstandard
    require(type(packet) is bytes and len(packet)>=9 and packet[:8]==b"XRwire01","not an original source response")
    flag,data=packet[8],packet[9:]
    require(flag<=2,"unknown original transport")
    def unzip(raw):
        require(type(raw) is bytes and 0<=zstandard.frame_content_size(raw)<=1<<30,"unbounded replay material")
        return zstandard.ZstdDecompressor().decompress(raw,max_output_size=1<<30,allow_extra_data=False)
    if flag==2:
        cert,compressed=caps.decode(data)
        body=caps.decode(unzip(compressed))
    else:
        cert,body=caps.decode(unzip(data) if flag else data)
    require(type(cert) is bytes and type(body) is list and len(body) in (3,6),"invalid original evidence")
    trust,program,host,notes=pinned(case,root)
    tag,table,signed=body[:3]
    expected,stats,_=table_claim(trust,table,signed,notes)
    with TemporaryDirectory() as tmp:
        loc=Path(tmp)
        if tag==b"XRseal01":
            require(len(body)==3,"unexpected sealed source input")
            file=loc/"source.receipt"
            file.write_bytes(cert)
            require(verified_journal(host,trust.raw_image.hex(),file)==expected,"different sealed original source")
        else:
            require(tag==b"XRlive01" and len(body)==6,"unknown hybrid source")
            delta,tape,code=body[3:]
            require(type(delta) is bytes and type(tape) is bytes and (code is None or type(code) is bytes),
                    "invalid stateful source input")
            if code is not None:
                program=loc/"original.bin"
                program.write_bytes(code)
            for name,value in [("single-prefix.bin",cert),("memory.delta",delta),("private.tape",tape),("expected.journal",expected)]:
                (loc/name).write_bytes(value)
            tool=folder/"target/release/source_hybrid_replay"
            proc=subprocess.run([tool,"verify-one",trust.raw_image.hex(),program,"19","80000000000",loc],capture_output=True)
            require(proc.returncode==0,"original native continuation replay failed: "+proc.stderr.decode(errors="replace"))
            actual=json.loads(proc.stdout)
            require(bytes.fromhex(actual["execution"]["journal"])==expected,"different locally executed journal")
            stats["native"]=actual
    return stats


def verified(case,end,mode,folder,root):
    trust,program,host,notes=pinned(case,root)
    base=folder/case/str(end)
    where=folder/("hybrid-"+case+str(end))
    series=folder/"hybrid"/case/str(end)
    if mode=="seal" or not (series/"normalized").is_file():
        series=base
    table=(series/"normalized").read_bytes()
    signed=caps.decode((series/"signed").read_bytes())
    start=perf_counter()
    if mode=="seal":
        e=int.from_bytes((series/"expected").read_bytes()[48:52],"big")
        receipt=base/"published"/str(e)/"source.receipt"
        journal=verified_journal(host,trust.raw_image.hex(),receipt)
        resources=dict(sealed=True,receipt_bytes=receipt.stat().st_size,receipt_sha256=sha256(receipt.read_bytes()).hexdigest())
    else:
        action="verify-one" if mode=="hybrid" else "verify-forest"
        tool=folder/"target/release/source_hybrid_replay"
        proc=subprocess.run([tool,action,trust.raw_image.hex(),program,"19","80000000000",where],
                            capture_output=True,check=False)
        if proc.returncode!=0:
            raise ValueError(proc.stderr.decode(errors="replace"))
        result=json.loads(proc.stdout)
        require(result["image"]==trust.raw_image.hex(),"unexpected native replay image")
        journal=bytes.fromhex(result["execution"]["journal"])
        sizes={file:(where/file).stat().st_size for file in ("memory.delta","private.tape",
               "single-prefix.bin" if mode=="hybrid" else "native-prefix.bin")}
        resources=dict(sealed=False,sizes=sizes,native=result)
    time=perf_counter()-start
    observed,views=openings(trust,journal,table,signed,notes)
    require(observed["size"]==end and journal==(series/"expected").read_bytes(),"unexpected target cutoff")
    previous=root/"recursive-source-2026-11-20"/("source-"+case)
    used=0
    for i,size,raw,chain in views[:-1]:
        part=previous/str(i)/"source.receipt" if size<=128 else folder/case/str(size)/"published"/str(i)/"source.receipt"
        if not part.is_file():
            continue
        actual=verified_journal(host,trust.raw_image.hex(),part)
        require(actual==fork.source_journal(trust.policy,size,i,chain),"different old genuinely proved source cutoff")
        used+=1
    return dict(case=case,mode=mode,**observed,program=trust.raw_image.hex(),policy=trust.policy.hex(),
                earlier_proved_sources=used,verified_seconds=time,table_bytes=len(table),
                signed_link_bytes=len(caps.encode(signed)),**resources)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("end",type=int)
    p.add_argument("mode",choices=("seal","hybrid","forest"))
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--root",type=Path,default=Path("tmp"))
    p.add_argument("--pack",type=Path)
    p.add_argument("--read",type=Path)
    p.add_argument("--fetched",action="store_true")
    a=p.parse_args()
    if a.read is not None:
        result=cold(a.case,a.read.read_bytes(),a.folder,a.root)
        require(result["size"]==a.end,"wrong signed original horizon")
    elif a.pack is not None:
        data,result=wire(a.case,a.end,a.mode,a.folder,a.root,fetched=a.fetched)
        a.pack.write_bytes(data)
    else:
        result=verified(a.case,a.end,a.mode,a.folder,a.root)
    print(json.dumps(result,sort_keys=True))
