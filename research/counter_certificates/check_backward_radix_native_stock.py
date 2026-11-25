"""Authorize the native producer's early large-archive heads with a genuine smaller source receipt."""

from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import subprocess
from tempfile import TemporaryDirectory

from backward_radix_service import read_key
from backward_radix_source import AREA as SOURCE, bind, prepare, stock_journal
from bench_backward_radix_native import build
from external_prefix_caps import decode
from stage_backward_radix_native import AREA


def main():
    job=prepare("sabre",16)
    receipt=SOURCE/"sabre16/receipt"
    statement=stock_journal(receipt)
    assert statement==job.expected
    signed=bind(statement,job.original.trust,job.original.signed,job.original.notes)
    full=AREA/"sabre"
    manifest=json.loads((full/"manifest.json").read_bytes())
    assert manifest["epochs"][:len(job.dates)]==job.dates
    pins=(full/"pins").read_bytes()
    count=len(job.cuts)
    prefix=bytearray(b"RdPin001"+pack(">I",count))
    for cut in job.cuts:
        value=pins[12+72*cut.index:12+72*(cut.index+1)]
        assert int.from_bytes(value[:8],"big")==cut.seq and value[8:40]==cut.last
        prefix.extend(value)
    requests=(full/"named-requests").read_bytes()
    expected=(full/"point-answers").read_bytes()
    chosen=[]
    cursor,at=12,0
    for _ in range(int.from_bytes(requests[8:12],"big")):
        epoch,seq,n=unpack_from(">IQH",requests,cursor)
        end=cursor+14+n
        size=int.from_bytes(expected[at:at+4],"big")
        if epoch<count:
            cut=job.cuts[epoch];key=requests[cursor+14:end]
            wire=expected[at+4:at+4+size]
            state=read_key(cut.seq,cut.last,key,1,decode(wire))
            positions=[p for p in job.original.names.get(key,()) if p<cut.end]
            assert len(positions)==(0 if state is None else state.count) and seq==cut.seq
            chosen.append((requests[cursor:end],expected[at:at+4+size],len(positions)))
        cursor=end;at+=4+size
    assert cursor==len(requests) and at==len(expected) and chosen
    binary=build()
    with TemporaryDirectory(dir=AREA) as work:
        d=Path(work)
        (d/"pins").write_bytes(prefix)
        (d/"request").write_bytes(b"RdCPUq02"+pack(">I",len(chosen))+b"".join(r[0] for r in chosen))
        subprocess.run([binary,full,"wavelet-self-lean-point",d/"request",d/"work",d/"actual","-"],
                       check=True,stdout=subprocess.DEVNULL)
        actual=(d/"actual").read_bytes()
        assert actual==b"".join(r[1] for r in chosen)
        subprocess.run([binary,d,"verify-point",d/"request",d/"verify","-",d/"actual"],
                       check=True,stdout=subprocess.DEVNULL)
    result=dict(authorized_raw_cutoffs=[c.end for c in job.cuts],original_signed_size=signed,
                verified_source_image=(SOURCE/"approved/backward_radix_source.id").read_text().strip(),
                verified_receipt_bytes=receipt.stat().st_size, source_journal_sha256=sha256(statement).hexdigest(),
                requests=len(chosen),positive=sum(bool(r[2]) for r in chosen),postings_in_returned_states=sum(r[2] for r in chosen),
                named_proof_sha256=sha256(actual).hexdigest(),proof_frame_bytes=len(actual),
                future_issuer_heads_available_to_verifier=0,proving_scope="only the independently issued Sabre16 source")
    (AREA/"sabre16-stock.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))


if __name__=="__main__":
    main()
