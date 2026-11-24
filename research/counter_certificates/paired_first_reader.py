"""Produce a complete actual BI first response under the same issuer, signature and historical questions."""

from bisect import bisect_left
from collections import defaultdict
from struct import pack

import rank_batch_service as native
from all_cutoff_window_service import AllCutoffs
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch
from packed_digit_runs import require
from progressive_bi_source import frame
import shared_window_genesis as genesis


def make_first(data,questions,*,pair=None,raw_archive=None,allow_replay=False,capture=None):
    """Price actual whole and source-separated wires. Pair selection and extra producer work are explicit."""
    kind='ordinary'
    cert=data.receipts[kind].read_bytes()
    signed=data.signature
    prepared,_=best_transport([cert,signed])
    fees={}
    winner=None
    def submit(name,tag,body):
        nonlocal winner
        original,codec=best_transport([tag,cert,signed,body])
        component,comp_codec=best_transport([tag,body])
        separate=b'PBJ1'+frame(prepared)+component
        fee=min(len(original),len(separate))
        fees[name]=dict(whole=len(original),source_separated=len(separate),codec=codec,component_codec=comp_codec)
        selected=original if len(original)<=len(separate) else separate
        if capture is not None:
            capture[name]=selected
        if winner is None or fee<winner[0]:
            winner=fee,name,selected

    standard,_=native.build(data,questions)
    submit('native',b'RBcold01',standard)
    end=data.sources[kind][1].index
    if end>=2:
        candidate=(max(1,end//2),end) if pair is None else tuple(pair)
        b=OrderedBatch(data,questions,raw_model='record' if raw_archive is not None else 'whole',raw_archive=raw_archive)
        # Stock directory and posting programs at the first covering native view, with one honest
        # past-view opening per used date and one shared pool of exact returned bytes.
        from progressive_issuer_views import fields
        sizes=[s.size for s in data.views[kind]]
        earliest=[bisect_left(sizes,q[2]) for q in b.qs]
        candidates=[('earliest-joint',earliest)]
        if earliest:
            candidates.append(('single-cover-joint',[max(earliest)]*len(earliest)))
        for name,chosen in candidates:
            by_view=defaultdict(list)
            for e,q in zip(chosen,b.qs,strict=True):
                by_view[e].append(q)
            body=bytearray(b'PBmulti2'+pack('>Q',0)+frame(b.prelude(by_view))+frame(b.raw.encode(0)))
            for e in chosen:
                body.extend(e.to_bytes(b.view_width,'big'))
            for e,group in sorted(by_view.items()):
                directory,program,_=fields(data,e,group)
                body.extend(frame(directory)+frame(program))
            submit(name,b'PBcold01',bytes(body))
        model=AllCutoffs(b,candidate)
        if allow_replay:
            cost,h,path,_=model.bounded()
        elif model.candidates[0]==0:
            fee,path=model.static(0)
            h=0;cost=fee+model.rawfees[0]
        else:
            path=None
        if path is not None:
            for ranked,label in ((False,'ordered'),(True,'original-rank')):
                submit(label,b'PBcold01',model.message(cost,h,path,ranked=ranked))
    if allow_replay:
        calendar=[s.size for s in data.views[kind][1:]]
        raw=data.raw[:calendar[-1]]
        for layout in range(3):
            submit('replay-'+str(layout),b'PBreplay1',[calendar,layout,genesis.record_tape(raw,layout)])
    require(winner is not None,'no valid original source response')
    return winner[2],winner[1],fees
