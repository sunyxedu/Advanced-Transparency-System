"""Bind cyclic live layouts to an existing signed cumulative source and its original BI/BG2 historical windows."""

from collections import defaultdict
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from cochange_posting_index import key_head
from ct_balance_log import route
from native_reorder_tape import take
from nested_terminal import Frontier
from packed_digit_runs import require
import rank_inferred_batch as inferred
import shared_manifest_source as original
from snapshot_window_service import parameters
from temporal_patricia_service import assemble
from traffic_linked_directory import EMPTY,read as linked_read
from traffic_linked_transition import verify


def normalized(manifests):
    states={};prior={};frames=[]
    for m in manifests:
        rows=[]
        for k,ref in m.rows:
            current=key_head(states.setdefault(k,Frontier()).append_leaf(ref))
            rows.append((k,prior.get(k),current));prior[k]=current
        frames.append(rows)
    return frames


def sources(trust,host,notes,receipt,signature,manifest,tape,*,held_linked=None):
    with TemporaryDirectory() as tmp:
        p=Path(tmp)/'source.receipt';p.write_bytes(receipt)
        source=original.verify(trust,p,host,signature,manifest,notes)
    r=BytesIO(tape);roots=[EMPTY]
    for rows in normalized(source.manifests):
        wire=take(r,int.from_bytes(take(r,4),'big'));root,_=verify(roots[-1],rows,wire);roots.append(root)
    require(not r.read(1),'unused linked source releases')
    if held_linked is not None:
        require(all(type(i) is int and 0<=i<len(roots) and roots[i]==h for i,h in held_linked.items()),
                'different retained linked checkpoint')
    return source,roots


def demand(kind,origin,views,q):
    latest=views[-1];n,raw=(latest.size,latest.raw) if kind=='ordinary' else (latest.cut.size,latest.cut.raw)
    _,pins=parameters(kind,origin,dict(enumerate(views)),q,n,raw)
    calendar={v.size if kind=='ordinary' else v.cut.size for v in views}
    jobs=defaultdict(list);order=[]
    for _,size,_,k,lo,hi,last,_ in q:
        authenticated=n if size in calendar else size
        jobs[k].append((authenticated,lo,hi,last));order.append((k,authenticated,lo,hi,last))
    return jobs,pins,order,n


def receive(kind,source,roots,q,body):
    require(type(body) is list and len(body)==5 and body[0]==b'TAkeys01','wrong conditional linked windows')
    _,proofs,ids,meta,payload=body
    origin=source.binary if kind=='ordinary' else source.grouped
    views=source.binary_views if kind=='ordinary' else source.grouped_views
    jobs,pins,order,n=demand(kind,origin,views,q);names=sorted(jobs)
    require(len(roots)==len(views) and len(ids)==len(meta)==len(names),'different linked query extent')
    proof_bank=[]
    for item in proofs:
        if item is None:proof_bank.append(None);continue
        k,nxt,h,path=item
        require(type(k) is bytes and type(nxt) is bytes and len(k)==len(nxt)==32,'wrong attached original route')
        proof_bank.append((int.from_bytes(k,'big'),int.from_bytes(nxt,'big'),h,path))
    require(all(type(j) is int and 0<=j<len(proof_bank) for j in ids) and set(ids)==set(range(len(proofs))),
            'missing or surplus gap evidence')
    heads={k:linked_read(roots[-1],route(k),proof_bank[j]) for k,j in zip(names,ids,strict=True)}
    declarations={k:() if h is None else (None,) for k,h in heads.items()}
    def bind(refs):
        for k,fields in zip(names,meta,strict=True):
            require(key_head(assemble(fields,refs[k]))==heads[k],'wrong original posting preimage under linked directory')
    answers,_=inferred.read(n,declarations,jobs,pins,payload,bind_roots=bind)
    return tuple(answers[key] for key in order)


def from_original(kind,source,q,payload):
    """Stronger control when the same full authenticated original normalized groups are already available."""
    origin=source.binary if kind=='ordinary' else source.grouped
    views=source.binary_views if kind=='ordinary' else source.grouped_views
    jobs,pins,order,n=demand(kind,origin,views,q);refs={}
    for k in jobs:
        history=source.by_key.get(route(k),())
        frontier=Frontier()
        for _,ref in history:frontier.append_leaf(ref)
        refs[k]=[frontier.root.ref] if history else []
    answers,_=inferred.read(n,refs,jobs,pins,payload)
    return tuple(answers[key] for key in order)
