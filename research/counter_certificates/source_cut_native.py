"""Stock recursive certificate for a canonical source prefix derived after a genuine later issuance."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace

from check_derived_source_cut import pack as encode,unpack
from check_source_extension import pinned
from ct_semantic_index import verified_journal
import derived_source_cut as cuts
from detached_graph_read import signed_link
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,fold,push_aligned


def field(v):
    return pack(">I",len(v))+v


def prepare(case,cut,original,dest,root):
    trust,_,host,notes=pinned(case,root)
    value=unpack(original.read_bytes())
    (expected,raw,_),_=cuts.cold(trust,host,notes,cut,value)
    _,cert,signature,(_,frames,groups,opening)=value
    src=dest/"parent.receipt";src.write_bytes(cert)
    old=verified_journal(host,trust.raw_image.hex(),src)
    body=bytearray(b"UCinput1"+trust.raw_image+old+pack(">Q",cut)+field(groups)+field(b"".join(opening)))
    before=0;peaks=[]
    for n,terms,tiles,names in frames:
        body.extend(pack(">II",n,terms)+b"".join(tiles)+names)
        for w,node in zip(aligned_widths(before,before+n),tiles,strict=True):
            push_aligned(peaks,w,node)
        before+=n
    old_raw=fold(tuple(v for _,v in peaks))
    out=b"UCcert01"+trust.raw_image+old+old_raw+expected+raw
    (dest/"input").write_bytes(body);(dest/"expected").write_bytes(out)
    return signature


def cold(case,cut,data,image,root):
    trust,_,host,notes=pinned(case,root)
    value=unpack(data)
    require(type(value) is list and len(value)==3 and value[0]==b"UCcold01" and type(value[1]) is bytes,
            "unrecognized projected source receipt")
    with TemporaryDirectory() as temporary:
        receipt=Path(temporary)/"derived.receipt";receipt.write_bytes(value[1])
        out=verified_journal(host,image,receipt)
    require(len(out)==272 and out[:40]==b"UCcert01"+trust.raw_image,"different original source or projection")
    old,old_raw,derived,raw=out[40:124],out[124:156],out[156:240],out[240:]
    end=int.from_bytes(old[40:48],"big")
    require(old[:40]==derived[:40]==b"CPCARRY1"+trust.policy and int.from_bytes(derived[40:48],"big")==cut
            and 0<cut<=end and 0<int.from_bytes(derived[48:52],"big")<=int.from_bytes(old[48:52],"big")<1<<trust.bits,
            "wrong original source prefix, epoch or policy")
    n,signed=signed_link(trust.origin,value[2],SimpleNamespace(size=end,raw=old_raw),notes)
    return dict(original_image=trust.raw_image.hex(),derived_image=image,parent_end=end,parent_raw=old_raw.hex(),
                derived_cut=cut,derived_journal=derived.hex(),derived_raw=raw.hex(),public_signed_size=n,signed=signed.hex())


def run(case,cut,base,parent,root,prove):
    where=base/f"native-{case}-{cut}";where.mkdir(parents=True,exist_ok=True)
    signature=prepare(case,cut,parent,where,root)
    image=(base/"source_cut_projection.id").read_text().strip()
    guest=base/"source_cut_projection.bin"
    _,_,host,_=pinned(case,root)
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve()),
             RAYON_NUM_THREADS=os.environ.get("RAYON_NUM_THREADS","12"));env.pop("RISC0_DEV_MODE",None)
    def job(command,filename):
        start=perf_counter()
        with (where/filename).open("w") as log:
            subprocess.run([host,*command],check=True,env=env,stdout=log,stderr=log)
        return perf_counter()-start
    seconds=job(["execute",guest,where/"input",where/"journal",where/"parent.receipt"],"execute.log")
    require((where/"journal").read_bytes()==(where/"expected").read_bytes(),"different native prefix computation")
    info=dict(execution_seconds=seconds,input_bytes=(where/"input").stat().st_size,checked_image=image)
    if prove:
        receipt=where/"cut.receipt"
        if not receipt.exists():
            fresh=where/"cut.next"
            info["prove_seconds"]=job(["prove",guest,where/"input",fresh,"succinct",where/"parent.receipt"],"prove.log")
            require(verified_journal(host,image,fresh)==(where/"expected").read_bytes(),"rejected resolved projected receipt")
            fresh.replace(receipt)
        wire=encode([b"UCcold01",receipt.read_bytes(),signature]);(where/"cold.wire").write_bytes(wire)
        info.update(stock_receipt_bytes=receipt.stat().st_size,sha256=sha256(receipt.read_bytes()).hexdigest(),
                    cold_bytes=len(wire),detached=cold(case,cut,wire,image,root))
    return info


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("case",choices=("sabre","go"));p.add_argument("cut",type=int)
    p.add_argument("file",type=Path);p.add_argument("--base",type=Path,default=Path("tmp/source-transition-reuse-2026-11-22"))
    p.add_argument("--root",type=Path,default=Path("tmp"));p.add_argument("--prove",action="store_true");p.add_argument("--read",action="store_true")
    a=p.parse_args();result=(cold(a.case,a.cut,a.file.read_bytes(),(a.base/"source_cut_projection.id").read_text().strip(),a.root)
                             if a.read else run(a.case,a.cut,a.base,a.file,a.root,a.prove))
    print(json.dumps(result,sort_keys=True))
