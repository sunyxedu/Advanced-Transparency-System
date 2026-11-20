"""Wire encoding for the checkpoint's recursive full-key directory and its canonical local tapes."""

from io import BytesIO

import balanced_history as balanced
import balanced_history_wire
import checkpoint_wire as wire
from packed_digit_runs import require
import repeat_directory as repeat


def profile():
    base=balanced.Profile(256,2,4,40,8)
    inner=repeat.BatchProfile(256,4,16,7,8,base,degree_sized=True)
    return repeat.BatchProfile(256,5,32,7,8,inner,degree_sized=True)


def header(p,state):
    full=p.local_bytes(state)
    if not state.size:
        return bytes([0])
    data=bytes([state.size,state.lanes])+full[4:]
    return data if state.repeated else data[:-32]


def unheader(p,data):
    require(type(data) is bytes and data,"missing repeat state")
    if data==bytes([0]):
        return repeat.EMPTY
    stream=BytesIO(data)
    def take(n):
        b=stream.read(n)
        require(len(b)==n,"short repeat state")
        return b
    n,k=take(2)
    require(0<k<=n<p.layout.capacity,"bad first-tag count")
    def packed(bits):
        value=int.from_bytes(take((k*bits+7)//8),"big")
        require(value.bit_length()<=k*bits,"noncanonical packed field")
        return value
    tags=packed(p.layout.bits+1)
    first=packed(p.layout.rank_bits)
    again=packed(1)
    state=repeat.State(n,k,tags,first,again,take(32),take(32) if again else balanced.EMPTY)
    require(not stream.read(1) and header(p,state)==data,"incorrect repeat-state encoding")
    return state


def step(out,p,w):
    if w is None:
        return
    if not isinstance(p,repeat.Profile) or type(w) is balanced.LeafStep:
        balanced_history_wire.step(out,p,w)
        return
    require(type(w) is balanced.PageStep,"invalid recursive directory transition")
    out.append(1)
    out.extend(w.rank.to_bytes(2,"big"))
    out.append(w.n)
    out.extend(header(p,w.local))
    if type(w.edges) is bytes:
        require(type(w.change) is repeat.Batch and not w.calls,"invalid partial generation")
        out.extend(w.edges)
        for i,inc in enumerate(w.change.increments,w.local.size):
            require(repeat.step_shape(inc)==p.layout.shapes[i],"different local increment topology")
            for obj in inc.prior:
                out.extend(obj.digest)
        step(out,p.child,w.change.directory)
        return
    require(type(w.change) is repeat.Closing and len(w.edges)==w.n,"missing closed generation")
    for i,(left,h) in enumerate(w.edges):
        if i:
            out.extend(p.word(left))
        out.extend(h)
    for key,ref in w.change.rows:
        wire.row(out,key,ref)
    for child in w.calls:
        step(out,p,child)
