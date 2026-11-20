"""Encode the opened part of a finite four-child balanced directory transition."""

import balanced_history as bh
import checkpoint_buffer as cb
import checkpoint_wire as wire
from packed_digit_runs import require


def step(out,p,proof):
    if proof is None:
        return
    if type(proof) is bh.LeafStep:
        out.append(0)
        data=proof.state if proof.state.base.size+proof.state.tail.size else None
        full={data:proof.change} if data is not None and proof.change is not None else {}
        wire.bucket_cut(out,p,data,full)
        require(not full,"unused old terminal opening")
        if proof.change is not None:
            for change in proof.change.appends:
                wire.compact_update(out,change,known=False)
        return
    require(type(proof) is bh.PageStep and type(proof.local) is cb.Literal and p.width==256 and p.arity==4
            and p.layout.capacity==4 and p.bucket.capacity in (8,16),"unsupported balanced guest profile")
    out.append(1)
    out.extend(proof.rank.to_bytes(2,"big"))
    out.extend((proof.n,proof.local.size))
    old=cb.open_literal(p,proof.local,proof.change.opening)
    for key,ref in old:
        wire.row(out,key,ref)
    if isinstance(proof.edges,bytes):
        out.extend(proof.edges)
    else:
        for i,(low,h) in enumerate(proof.edges):
            if i:
                out.extend(p.word(low))
            out.extend(h)
        for kid in proof.calls:
            step(out,p,kid)
