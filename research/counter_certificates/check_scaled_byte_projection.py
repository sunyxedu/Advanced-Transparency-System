"""Execute and price a larger signed Go byte statement without treating execution as a stock proof."""

from hashlib import sha256
import json
from pathlib import Path

from build_byte_row_projection import ROOT,run
from byte_row_projection import decode_plan,delivery,prepare
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARD_ROOT
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import read_questions


def main():
    n=49152;directory=Path('tmp/go-scaled-direct-2026-11-22');dest=ROOT/'go49152';dest.mkdir(exist_ok=True,parents=True)
    s=obtain('go',n);dates=[v.size for v in s.views['ordinary'][1:]]
    plans=caps.decode((GUARD_ROOT/'byte-planner/go49152.cbor').read_bytes())
    pages=prepare(s.raw,plans,dates)
    job=dest/'complete.job';job.write_bytes(pages.job);job.with_suffix('.journal').write_bytes(pages.journal)
    words=tuple(int(v) for v in (10,32,46,47));classes=caps.decode(Path('tmp/memchr-policy-2026-11-23/49152/classes.cbor').read_bytes())
    require(len(classes)==len(s.raw),'missing actual historical observation')
    for (length,desc,_,_),row in zip(pages.entries,classes,strict=True):
        require(len(row)==length,'different byte observer width')
        for a,b,ex in decode_plan(length,desc):
            admitted=sum(1<<j for j,v in enumerate(words) if ex&(1<<v))
            require(all((c & ~admitted)==0 for c in row[a:b]),'closed a byte required by the exact original observer')
    run(job,'execute')
    sig=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
    signed_size,_,_=signed.read(s.trust.origin,s.tree.at(n),sig,s.notes)
    report=dict(source='real original Wasm profile and signed genuine raw stream; later auxiliary roots from local reconstruction',
              native_execution_only=True,stock_receipt=None,external_signed_size=signed_size,
              raw_records=n,raw_bytes=sum(map(len,s.raw)),pages=pages.tree.count,officially_certified_earlier=[0,16,20,128],
              fields=pages.work,cases={})
    # Match the actual data and existing strong literal record-tape layouts at this precise terminal cut.
    literal=min((best_transport([b'RGfull01',sig,dates,k,genesis.record_tape(s.raw,k)])[0] for k in range(3)),key=len)
    for name in ('tip-single','mixed-256','previous-210'):
        folder=directory/name;qs=read_questions(codec.decode((folder/'request').read_bytes()));expected=wanted(s,qs)
        ref=caps.decode((folder/'golden').read_bytes());require([sha256(caps.encode(v)).digest() for v in expected]==ref,'different saved original answers')
        positions={p for ans in expected for p,_ in ans}
        high=genesis.public_request(dates,qs)[2];require(high==n,'workload does not reach the signed terminal raw extent')
        payload=delivery(pages,s.raw,n,positions,dates,qs,sig,b'');wire,k=best_transport(payload)
        report['cases'][name]=dict(real_requests=len(qs),return_positions=len(positions),full_literal=len(literal),
                                projected_without_receipt=len(wire),measured_transport=k,
                                additional_credential_break_even=len(literal)-len(wire))
        (dest/(name+'.projection')).write_bytes(wire)
    (dest/'execute-prices.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':main()
