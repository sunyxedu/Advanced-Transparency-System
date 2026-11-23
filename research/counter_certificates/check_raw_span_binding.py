"""Check embedded bridge positions, domain and terminal pins on genuine stock-proof samples."""

from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random

from check_raw_gap_service import config
import external_prefix_caps as caps
from multihead_repair_receiver import transport
from native_reorder_tape import natural
from partial_raw_gap_service import read
from partial_wasm_guard import ROOT
from raw_span_projection import SpanBook,group_runs,parse_span,span_packet,accept
from shared_window_service import read_questions
import shared_window_codec as codec


def altered_bridge(packet):
    # Change only a public byte INSIDE the certified computation. The outer SHA post-state is unaltered.
    f=BytesIO(packet);flags=natural(f);g=natural(f)
    if flags%2:return None
    pos=0;visible=0;target=None
    for _ in range(g):
        offset=natural(f);k=natural(f);spans=[natural(f) for _ in range(k)]
        visible+=64*offset
        if len(spans)>1:target=visible
        visible+=64*sum(spans[1::2]);pos+=offset+sum(spans)
    if target is None:return None
    wire=bytearray(packet);wire[f.tell()+32*g+target]^=3
    assert parse_span(bytes(wire)).digest==parse_span(packet).digest
    return bytes(wire)


def unit():
    rng=Random(933);rows=[rng.randbytes(64*18+j) for j in range(5)]
    holes=[[(0,1),(3,2),(9,1),(15,1)] for _ in rows]
    checked=0
    for threshold in (-1,0,2,3,20):
        book=SpanBook(rows,holes,[1,3,5],threshold,limit=3)
        for n in (1,2,3,4,5):
            pkt=book.delivery(rows,n,{0},[n],[],b'x')
            for i,r in enumerate(pkt[2]):
                wrapped=parse_span(r)
                assert wrapped.digest==sha256(b'\0'+rows[i]).digest()
                assert wrapped.complete_value==(rows[i] if i==0 else None)
                for a,data in wrapped.chunks:assert data==rows[i][a:a+len(data)]
            facts=[t for r in pkt[2] for t in parse_span(r).facts]
            accept(book.journal,pkt[4],facts,pkt[5]);checked+=1
    return checked


def genuine():
    area=ROOT/'sabre464/span3-3657/ordinary-464-few'
    p=transport((area/'wire').read_bytes())
    q=read_questions(codec.decode((area/'req').read_bytes()));dates=caps.decode((area/'dates').read_bytes())
    _,trust,_,_,_,go=config('sabre')
    from build_raw_gap_guest import HOST
    pin=(ROOT/'raw-span.id').read_text().strip()
    guard=ROOT/'sabre/guard-sparse/check'
    def test(obj):
        return read(trust,'ordinary',dates,q,obj,pin,HOST,guard,go,sparse=True)
    good,stats=test(p)
    assert caps.encode([sha256(caps.encode(x)).digest() for x in good])==(area/'expected').read_bytes()
    outcomes={}
    def reject(label,bad):
        try:test(bad)
        except ValueError as e:outcomes[label]=str(e)
        else:raise AssertionError('changed original observation accepted')
    bad=deepcopy(p)
    for i,b in enumerate(bad[2]):
        changed=altered_bridge(b)
        if changed is not None:bad[2][i]=changed;break
    else:raise AssertionError('no real public bridge')
    reject('visible byte changed but original leaf still matches',bad)
    bad=deepcopy(p);bad[3]=b'';reject('missing origin of hidden intervals',bad)
    bad=deepcopy(p);bad[4][0][-1]+=1;reject('truncated certified page',bad)
    return stats,outcomes


if __name__=='__main__':
    trials=unit();stats,negative=genuine()
    print(dict(span_cuts=trials,negative=negative,stats=stats))
    (ROOT/'span-negative.json').write_text(json.dumps(negative,indent=2)+'\n')
