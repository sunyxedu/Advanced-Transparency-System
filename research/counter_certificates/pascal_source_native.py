"""Certify the immutable Pascal search root of a genuine original flat B+ release."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

import compact_snapshot_hash as compact
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader,field
from original_extension_indexes import build_case
from packed_digit_runs import require
from pascal_range_index import Layout
from rank_page_cover import split_size
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_hash_archive as index
import snapshot_window_service as windows
from weighted_group_dictionary import branch


def old_shape(archive):
    leaves=[];ops=[]
    def page(pid):
        p=archive.pages[pid]
        def run(at,n):
            if not n:return index.EMPTY
            if n==1:
                item=p.slots[at]
                if p.level:return page(item)
                value=archive.terms[item]
                ops.append(0);leaves.append(value)
                return 1,value
            half=split_size(n)
            a,l=run(at,half);b,r=run(at+half,n-half)
            ops.append(1)
            return a+b,branch(a,l,b,r)
        return run(0,len(p.slots))
    root=page(archive.root)
    bits=bytearray((len(ops)+7)//8)
    for i,v in enumerate(ops):bits[i//8]|=v<<(7-i%8)
    return root,bytes(bits),leaves


def material(case,end,root,folder,mode="pascal"):
    require(mode in ("pascal","rfc"),"unknown immutable lookup root")
    tag=bytes([int(mode=="rfc")]);
    s=build_case(case,end,root=root)
    old=index.Archive();m=flat.Material(s,old)
    raw=folder/(case+str(end))/"receipt"
    old_image=(folder/"approved/flat_sorted_source.id").read_text().strip()
    journal=verified_journal(s.host,old_image,raw)
    anchor=flat.Anchor.parse(journal)
    require(anchor.last==m.cuts[-1] and anchor.catalogue==m.catalogue.root(),"different sealed flat history")
    state,tags,leaves=old_shape(old)
    require(state==(anchor.last.count,anchor.last.digest),"old native postfix does not reproduce the actual flat receipt")
    layout=Layout([row for frame in m.records for row in frame],mode=mode)
    require(leaves==[index.occurrence(*q) for q in layout.rows],"old proof leaves differ from sorted native occurrences")
    private=b"PVinput1"+tag+bytes.fromhex(old_image)+field(journal)+tags+b"".join(leaves)
    expected=b"PVclaim1"+tag+bytes.fromhex(old_image)+sha256(journal).digest()+pack(">Q",layout.count)+layout.digest
    return s,m,layout,raw,old_image,journal,private,expected


@dataclass(frozen=True)
class Approved:
    original: object
    head: object


def context(kind,trust,image,bh_image,native_image,host,notes,envelope,mode="pascal"):
    require(type(envelope) is list and len(envelope)==5 and envelope[0]==b"PVctx001"
            and all(type(v) is bytes for v in envelope[1:]),"invalid Pascal stock source evidence")
    _,proof,bh,prior,signed=envelope
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/"receipt";f.write_bytes(proof)
        verified=verified_journal(host,image,f)
    r=Reader(verified)
    require(mode in ("pascal","rfc") and r.take(8)==b"PVclaim1" and r.number(1)==int(mode=="rfc")
            and r.take(32)==bytes.fromhex(bh_image) and r.take(32)==sha256(bh).digest(),
            "wrong original flat authority or journal")
    n,root=r.number(8),r.take(32);r.done()
    actual=flat.bind(kind,trust,native_image,prior,bh,caps.decode(signed),notes)
    require(actual.anchor.last.count==n,"different original posting count")
    return Approved(actual,index.Head(actual.anchor.last.size,n,root,-1))


def build_query(data,layout,kind,requests):
    last=data.views[kind][-1];epoch=len(data.views[kind])-1
    ids=sorted({epoch}|{v[0] for v in requests})
    raw_size,raw,_=release(kind,last)
    q,pins=windows.parameters(kind,data.sources[kind],{i:data.views[kind][i] for i in ids},requests,raw_size,raw)
    paths=bytearray();ranks._raw_packet(data.tree.at(raw_size),ranks._params(raw_size,pins),(),pins,paths)
    head=index.Head(raw_size,layout.count,layout.digest,-1)
    return [b"PVquery1",data.catalogues[kind].prove(ids),bytes(paths),compact.compact(head,q,layout.prove(q,data.raw))]


def read_query(approved,requests,packet):
    require(type(packet) is list and len(packet)==4 and packet[0]==b"PVquery1","invalid Pascal query")
    old=approved.original;last=old.anchor.last
    views,clocks=issued.verify_with_clocks(old.native,sorted({last.epoch}|{q[0] for q in requests}),packet[1])
    n,h,_=release(old.kind,views[last.epoch]);require((n,h,clocks[last.epoch])==(last.size,last.raw,last.chain),
                                                      "different native original end")
    q,pins=windows.parameters(old.kind,old.native,views,requests,n,h)
    r=Reader(packet[2]);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},r);r.done()
    return index.read(approved.head,q,packet[3])


def run(case,end,out,root,old_folder,prove,mode="pascal"):
    s,_,layout,parent,old_image,bh,private,expected=material(case,end,root,old_folder,mode)
    target=out/(case+str(end)+("-rfc" if mode=="rfc" else ""));target.mkdir(parents=True,exist_ok=True)
    (target/"input").write_bytes(private);(target/"expected").write_bytes(expected)
    image=(out/"pascal_source.id").read_text().strip();program=out/"pascal_source.bin"
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve()),
             RAYON_NUM_THREADS=os.environ.get("RAYON_NUM_THREADS","12"));env.pop("RISC0_DEV_MODE",None)
    def call(mode,dest,*options):
        start=perf_counter()
        with (target/(mode+".log")).open("w") as f:
            subprocess.run([s.host,mode,program,target/"input",dest,*options,parent],env=env,stdout=f,stderr=f,check=True)
        return perf_counter()-start
    execute=call("execute",target/"journal")
    require((target/"journal").read_bytes()==expected,"actual Pascal computation disagrees with Python")
    result=dict(layout=mode,original_bh_image=old_image,bh_journal_sha256=sha256(bh).hexdigest(),original_receipt_bytes=parent.stat().st_size,
                new_image=image,terminal=end,postings=layout.count,old_root=flat.Anchor.parse(bh).last.digest.hex(),
                new_root=layout.digest.hex(),input_bytes=len(private),execution_seconds=execute)
    if prove:
        receipt=target/"receipt"
        if not receipt.exists():
            pending=target/"receipt.next"
            result["prove_seconds"]=call("prove",pending,"succinct")
            require(verified_journal(s.host,image,pending)==expected,"stock client rejected Pascal source")
            pending.replace(receipt)
        require(verified_journal(s.host,image,receipt)==expected,"different archived immutable source")
        result.update(receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),receipt_bytes=receipt.stat().st_size)
        for kind in ("ordinary","grouped"):
            issuer=verified_journal(s.host,s.images[kind],s.receipts[kind])
            proof=[b"PVctx001",receipt.read_bytes(),bh,issuer,caps.encode(s.signature)]
            actual=context(kind,s.trust,image,old_image,s.images[kind],s.host,s.notes,proof,mode)
            require(actual.head.digest==layout.digest,"wrong independently verified search root")
            (target/(kind+".context")).write_bytes(caps.encode(proof))
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("case",choices=("sabre","go"));p.add_argument("end",type=int)
    p.add_argument("--root",type=Path,default=Path("tmp"));p.add_argument("--out",type=Path,default=Path("tmp/pascal-source-2026-11-22"))
    p.add_argument("--original",type=Path,default=Path("tmp/flat-sorted-source-2026-11-22"));p.add_argument("--prove",action="store_true")
    p.add_argument("--mode",choices=("pascal","rfc"),default="pascal")
    a=p.parse_args();print(json.dumps(run(a.case,a.end,a.out,a.root,a.original,a.prove,a.mode),sort_keys=True))
