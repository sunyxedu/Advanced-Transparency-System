"""Resolved native proof of a true mutable slot prefix, with only the remaining original transitions replayed."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from causal_graph_cells import Cut
from causal_graph_receipt import profile_wire
from compact_manifest_projection import natural
from ct_semantic_index import varint, verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
from monotone_graph import Reader, field
import online_slot_dictionary as online
from packed_digit_runs import require
import registered_rows as grouped
import shared_window_codec as transport
from vindex_history import digest, uint


def job(trust,frames,checkpoint,claims):
    require(0<len(frames)==checkpoint.view.epoch and len(claims)==2 and checkpoint.scope==trust.rules().scope,
            "different original prefix or authority list")
    header=profile_wire(trust.rules(),trust.origin.encode(),trust.raw_image)
    raw=b"OSinput1"+header+b"".join(image+field(journal) for image,journal in claims)+pack(">I",len(frames))
    raw+=b"".join(pack(">II",m.count,len(m.rows))+b"".join(m.roots)+m.entries() for m in frames)
    public=(b"OSseal01"+trust.raw_image+trust.policy+checkpoint.scope+checkpoint.view.wire()+checkpoint.history
            +b"".join(image+sha256(journal).digest() for image,journal in claims))
    return raw,public


@dataclass(frozen=True)
class Anchor:
    tip:online.Checkpoint
    original:online.Source


def compact_prior(kind,original,signed,request):
    end=original[1]
    p=end.state if kind=="ordinary" else end.cut
    aux=end.state.mapping if kind=="ordinary" else end.root
    same=request[0]==end.index and request[7]==aux
    mode=1 if (p.size,p.raw)==(signed[1],signed[2]) else 2 if (p.size,p.raw)==(request[1],request[2]) else 0
    result=(b"OSprior1"+bytes([mode+4*same])+varint(end.index)+varint(p.size)+(b"" if mode else p.raw)
            +(b"" if same else aux)+(end.vm if kind=="ordinary" else p.continuation)+end.history)
    if kind=="grouped":
        result+=varint(p.events)+varint(p.rows)+p.journal+p.tape
    return result


def expand_prior(kind,trust,compact,signed,request):
    r=Reader(compact)
    require(r.take(8)==b"OSprior1" and kind in ("ordinary","grouped"),"wrong compact original authority")
    flag=r.number(1)
    held,mode=divmod(flag,4)
    e,n=natural(r),natural(r)
    require(held<=1 and mode<3 and type(signed) is list and len(signed)==7 and type(request) in (tuple,list) and len(request)==8,
            "invalid native authority fields")
    if mode:
        size,raw=(signed[1],signed[2]) if mode==1 else (request[1],request[2])
        require(size==n and digest(raw),"wrong candidate terminal raw pin")
    else:
        raw=r.take(32)
    if held:
        require(request[0]==e and digest(request[7]),"different original terminal aux")
    mapping=request[7] if held else r.take(32)
    chain,history=r.take(32),r.take(32)
    p=trust.rules()
    if kind=="ordinary":
        terminal=binary.Endpoint(e,binary.service.State(n,raw,mapping),chain,history)
        prior=b"BIclaim1"+bytes([2,p.bits])+p.scope+trust.raw_image+binary.genesis(p).wire()+terminal.wire()
    else:
        cut=Cut(n,natural(r),natural(r),raw,chain,r.take(32),r.take(32))
        terminal=grouped.State(e,mapping,cut,history)
        prior=b"BGclaim2"+bytes([2,p.bits])+p.scope+trust.raw_image+grouped.genesis(p).wire()+terminal.wire()
    r.done()
    return prior


def verify(kind,trust,outer_image,prior_image,host,receipt,prior,signed,cut_path,notes=None,*,first_step=None,request=None):
    """Both program identities come from the reader's trusted configuration."""
    claim=Reader(verified_journal(host,outer_image,receipt))
    p=trust.rules()
    require(trust.parts[2]==2 and claim.take(8)==b"OSseal01" and claim.take(32)==trust.raw_image
            and claim.take(32)==trust.policy and claim.take(32)==p.scope,"unexpected mutable-slot guest or policy")
    view=online.View.parse(claim.take(112))
    tip=online.Checkpoint(p.scope,view,claim.take(32))
    require(kind in ("ordinary","grouped"),"unknown historical source")
    authorities=[(claim.take(32),claim.take(32)) for _ in range(2)]
    claim.done()
    require(type(prior) is bytes,"missing original authority")
    if prior.startswith(b"OSprior1"):
        prior=expand_prior(kind,trust,prior,signed,request)
    require(authorities[0 if kind=="ordinary" else 1]==(bytes.fromhex(prior_image),sha256(prior).digest()),
            "unsupported original authority or altered native journal")
    r=Reader(prior)
    require(r.take(8)==(b"BIclaim1" if kind=="ordinary" else b"BGclaim2") and r.take(2)==bytes([2,p.bits])
            and r.take(32)==p.scope and r.take(32)==trust.raw_image,"different original source ABI")
    schema=binary if kind=="ordinary" else grouped
    state=binary.Endpoint if kind=="ordinary" else grouped.State
    first,last=state.parse(r),state.parse(r)
    r.done()
    require(first==schema.genesis(p) and 0<view.epoch<=last.index<p.stride,"disconnected native source")
    final=last.state if kind=="ordinary" else last.cut
    n,root=signed_link(trust.origin,signed,final,notes)
    verified=(p,last,n,root) if kind=="ordinary" else grouped.VerifiedGroupSource(p,last,n,root)
    source=online.Source(kind,verified)
    if cut_path is None:
        require(type(first_step) is bytes,"missing original prefix attachment")
        step=caps.decode(first_step)
        require(type(step) is list and len(step)==7 and step[0]==b"OSstep01" and step[1]==view.epoch+1
                and type(step[2]) is list and len(step[2])==2,"wrong first tail publication")
        pins,_,_=source.pins((view.epoch,view.epoch+1),step[2][0])
    else:
        pins,_,_=source.pins((view.epoch,),cut_path)
    require(view.source_pin()==pins[view.epoch].underlying(),"sealed mutable state lies on a different raw source history")
    return Anchor(tip,source)


def finish(anchor,steps,*,through=None):
    source=anchor.original
    stop=source.epochs if through is None else through
    require(uint(stop) and anchor.tip.view.epoch<=stop<=source.epochs,"invalid tail horizon")
    tip=anchor.tip
    for packet in steps:
        tip=online.advance(source,tip,packet)
    require(tip.view.epoch==stop,"incomplete mutable slot history after the native proof")
    return tip


_SIGNATURE={b"OSresum1":3,b"OSgen001":2,b"OSlocal1":2,b"OSlocal2":2}


def pack_delivery(value):
    """Use the same lossless choices for the anchored protocol and its complete genesis controls."""
    require(type(value) is list and len(value)>3 and value[0] in _SIGNATURE and type(value[1]) is bytes,
            "unsupported slot transport")
    native=value.copy()
    j=_SIGNATURE[value[0]]
    native[j]=caps.encode(value[j])
    direct=caps.encode(value)
    together=transport.encode(native)[0]
    rest=transport.encode([native[0],*native[2:]])[0]
    separate=field(native[1])+rest
    options=(direct,together,separate)
    mode=min(range(3),key=lambda i:len(options[i]))
    return b"OStrans1"+bytes([mode])+options[mode],dict(literal=len(direct),common_transport=len(together),
           separate_receipt=len(separate),selected=9+len(options[mode]),mode=mode)


def unpack_delivery(data):
    require(type(data) is bytes,"expected a transported slot response")
    if not data.startswith(b"OStrans1"):
        return caps.decode(data)
    r=Reader(data)
    r.take(8)
    mode=r.number(1)
    require(mode<=2,"invalid slot transport mode")
    if mode==0:
        return caps.decode(r.take(len(data)-r.at))
    receipt=r.take(r.number(4)) if mode==2 else None
    value=transport.decode(r.take(len(data)-r.at))
    require(type(value) is list and value and value[0] in _SIGNATURE,"malformed transported slot certificate")
    if mode==2:
        value.insert(1,receipt)
    j=_SIGNATURE[value[0]]
    require(len(value)>j and type(value[j]) is bytes,"malformed original signature in slot transport")
    value[j]=caps.decode(value[j])
    return value


def cold(kind,trust,outer_image,prior_image,host,notes,request,bundle):
    v=unpack_delivery(bundle)
    require(type(v) is list and len(v)==7 and v[0]==b"OSresum1" and type(v[1]) is bytes and type(v[5]) is list,
            "invalid sealed mutable-slot response")
    _,sealed,prior,signed,cut_path,steps,proof=v
    with TemporaryDirectory() as tmp:
        file=Path(tmp)/"prefix.receipt"
        file.write_bytes(sealed)
        anchor=verify(kind,trust,outer_image,prior_image,host,file,prior,signed,cut_path,notes,
                      first_step=steps[0] if steps else None,request=request)
    tip=finish(anchor,steps)
    return online.read(anchor.original,tip,request,proof)
