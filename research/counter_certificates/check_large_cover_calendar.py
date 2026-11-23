"""Price historical static snapshot placement against real Go windows and independently replayed raw fanout."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from hashlib import sha256
from itertools import accumulate
import json
from pathlib import Path

from bidirectional_cover_calendar import Calendar, Read, Session, raw_sessions
from check_ct_certified_service import policy
from check_scaled_go_trace import held_history
from checkpoint_service import State
import external_prefix_caps as caps
from scaled_go_direct_source import CALENDAR, original
from scaled_go_trace_service import truth, validate
import shared_window_codec as transport
from shared_window_service import read_questions


SOURCE=Path('tmp/go-scaled-direct-2026-11-22')
OUT=Path('tmp/bidirectional-cover-calendar-2026-11-23')


def run():
    trust,wasm,reader,_,rows,_,_=original()
    keys=[]
    with policy(reader,wasm,trust.policy) as project:
        for i in range(0,len(rows),256):
            keys.extend(project(rows[i:i+256]))
    assert caps.encode(keys)==(SOURCE/'native-labels.cbor').read_bytes()
    occurrences=list(accumulate((len(set(group)) for group in keys),initial=0))
    lengths=list(accumulate(map(len,rows),initial=0))
    positions={}
    for p,names in enumerate(keys):
        for key in set(names):
            positions.setdefault(key,[]).append(p)
    ends=[0,*CALENDAR]
    counts=[occurrences[t] for t in ends]
    raw=[lengths[t] for t in ends]
    views=dict(enumerate(State.decode(x) for x in caps.decode((SOURCE/'views.cbor').read_bytes())))
    held=held_history()
    assert all(views[i]==view for i,view in held.items())
    fees=[32*max(0,2*c-1) for c in counts]
    geometric={}
    for i,c in enumerate(counts):
        if c:
            geometric[c.bit_length()]=i
    fixed=tuple(geometric.values())
    horizon=len(CALENDAR)
    report=dict(records=len(rows),events=occurrences[-1],raw_bytes=lengths[-1],keys=len(positions),
                cryptographically_preheld_sizes=[held[i].size for i in sorted(held)],
                experimental_epochs=horizon+1-len(held),geometric=list(fixed),
                logical_full_binary_digest_bytes=sum(fees[i] for i in fixed),
                eager_digest_bytes=sum(fees),cases={})
    for name in ('previous-210','mixed-256','certified-128-dense','tip-single'):
        group=SOURCE/name
        qs=read_questions(transport.decode((group/'request').read_bytes()))
        validate(views,qs)
        ans=truth(positions,rows,qs)
        assert [sha256(caps.encode(a)).digest() for a in ans]==caps.decode((group/'golden').read_bytes())
        for arrival in ('live','deferred','mixed'):
            reads=[]
            at=defaultdict(list)
            for j,q in enumerate(qs):
                i,_,_,_,lo,hi,_,_=q
                h=bisect_left(ends,hi) if lo<hi else 0
                t=(i if arrival=='live' else horizon if arrival=='deferred' or j%3==0
                   else i if j%3==1 else min(horizon,i+8))
                a=min(h,bisect_right(ends,lo)-1)
                reads.append(Read(h,t,fallback=raw[h]-raw[a]))
                at[t].append((a,h))
            base=Calendar(raw,[0]*(horizon+1),reads)
            gs=base.price(fixed)
            best=gs
            budget=sum(fees[i] for i in fixed)
            for tariff in (0,1,8):
                priced=Calendar(raw,[0]*(horizon+1),reads,[b*tariff for b in fees])
                for candidate in priced.frontier(len(fixed)):
                    price=base.price(candidate.sites)
                    if sum(fees[i] for i in candidate.sites)<=budget and (
                        price.excess, sum(fees[i] for i in candidate.sites)) < (
                            best.excess, sum(fees[i] for i in best.sites)):
                        best=price
            report['cases'][name+'-'+arrival]=dict(requests=len(qs),output_positions=sum(map(len,ans)),
                no_static=base.price(()).excess,eager=base.price(range(1,horizon+1)).excess,
                geometric_scan_bytes=gs.excess,selected_scan_bytes=best.excess,selected=best.sites,
                selected_digest_bytes=sum(fees[i] for i in best.sites))
            groups=[Session(t,tuple(spans)) for t,spans in at.items()]
            joint=raw_sessions(raw,groups)
            chosen=joint.price(fixed)
            for tariff in (0,1,8):
                variant=raw_sessions(raw,groups,[b*tariff for b in fees])
                for candidate in variant.frontier(len(fixed)):
                    s=joint.price(candidate.sites)
                    if sum(fees[i] for i in s.sites)<=budget and (
                        s.excess,sum(fees[i] for i in s.sites)) < (chosen.excess,sum(fees[i] for i in chosen.sites)):
                        chosen=s
            report['cases'][name+'-'+arrival]['shared_by_arrival']=dict(
                sessions=len(groups),geometric_scan_bytes=joint.price(fixed).excess,
                selected_scan_bytes=chosen.excess,selected=chosen.sites,
                selected_digest_bytes=sum(fees[i] for i in chosen.sites))
    OUT.mkdir(exist_ok=True,parents=True)
    (OUT/'large-calendar.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':
    run()
