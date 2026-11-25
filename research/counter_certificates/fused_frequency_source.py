"""Raw-only tapes and detached original-window verification for a physically persistent fused guest."""

from bisect import bisect_left
from collections import defaultdict
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from build_fused_frequency import AREA,HOST
import checkpoint_manifest
from check_causal_cochange_origin import public
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
from fork_checkpoint import EMPTY_CHAIN,append,source_journal
from frequency_bank_step import View
from incidence_directory import GENESIS,Pin,Publisher
from incidence_query import read
from monotone_graph import Reader
from ordered_catalog_receipt import _decode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_inclusion
from source_key_classes import partition,source_input
import shared_window_genesis_head as signed_head
from vindex_history import verify_raw_records


def birth_sidecar(old_root,group_keys,proof):
    group_keys=set(group_keys)
    names=set(group_keys)
    ops=[]
    if proof:
        root,_=_decode([old_root],proof)[0]
        stack=[(root,False)]
        while stack:
            v,done=stack.pop()
            if done:ops.append(None)
            elif v.left is None:
                names.update((v.head.lo[0],v.head.hi[0]));ops.append(v.head)
            else:stack.extend(((v,True),(v.right,False),(v.left,False)))
    extra=sorted(names-group_keys)
    indices={k:j for j,k in enumerate(sorted(names))}
    data=bytearray(pack('>I',len(extra)))
    for k in extra:data.extend(pack('>I',len(k))+k)
    if ops:
        data.extend(pack('>I',sum(v is not None for v in ops)))
        for v in ops:
            if v is None:data.append(1);continue
            data.append(0);data.extend(pack('>QII',v.n,v.height,indices[v.lo[0]]))
            if v.n>1:data.extend(pack('>I',indices[v.hi[0]]))
            data.extend(v.body)
    return bytes(data)


def births(old,groups,cut):
    proof=b''
    if groups:
        tag,actions,proof,*_=decode(cut)
        require(tag==b'IncUpd01' and len(actions)==len(groups),'wrong current reference update')
    return birth_sidecar(old.births,(k for k,_ in groups),proof)


def fixture(case,records,labels,dates,policy):
    require(len(records)==len(labels) and dates[-1]<=len(records),'incomplete semantic reference rows')
    owner=Publisher('frequency')
    raw=Directory(TreeHash,True);history=Directory(TreeHash,True)
    for body in records:raw.append_leaf(TreeHash.leaf(body))
    previous=0;chain=EMPTY_CHAIN;old=GENESIS
    views,frames,snaps,manifests=[],[],[],[]
    for e,n in enumerate(dates,1):
        rows=records[previous:n];classified=labels[previous:n]
        local=defaultdict(list)
        for p,(b,ks) in enumerate(zip(rows,classified,strict=True),previous):
            d=TreeHash.leaf(b)
            for k in set(ks):local[k].append((p,d))
        groups=sorted(local.items())
        snap,cut,_=owner.append(groups)
        side=births(old,groups,cut)
        manifest,_=checkpoint_manifest.make(policy,previous,rows,classified)
        chain=append(chain,manifest.statement())
        v=View(n,raw.at(n).root,chain,snap.pin)
        history.append_leaf(v.atom(e))
        dictionary=partition(classified)
        base=source_input(previous,rows,dictionary)
        frames.append(SimpleNamespace(base=base,side=side,rows=rows,labels=classified,groups=groups,
                                      dictionary=dictionary,previous=previous,stop=n))
        views.append(v);snaps.append(snap);manifests.append(manifest.statement())
        old=snap.pin;previous=n
    return SimpleNamespace(case=case,policy=policy,records=records,labels=labels,dates=dates,views=views,
                           frames=frames,owner=owner,snaps=snaps,manifests=manifests,raw=raw,history=history)


def original(case,end):
    from frequency_bank_step import capture
    large=capture(case,464 if case=='sabre' else 144)
    cols=defaultdict(list)
    for k,ps in large.reference.original.names.items():
        for p in ps[:bisect_left(ps,end)]:cols[p].append(k)
    dates=[v.size for v in large.views if v.size<=end]
    require(dates[-1]==end,'unknown original issued cutoff')
    out=fixture(case,large.reference.records[:end],[cols[i] for i in range(end)],dates,large.reference.original.trust.policy)
    require(out.views==large.views[:len(dates)] and out.history.root()==large.history.at(len(dates)).root,
            'different exact previously licensed raw, original CARRY, or native frequency history')
    return out


def frame(v,mode,wasm=None):
    prefix=pack('>I',len(wasm))+wasm if wasm is not None else b''
    return prefix+v.base+bytes([mode])+v.side


def tape(frames):
    return b''.join(pack('>II',len(body),0)+body+bytes([i+1<len(frames)]) for i,body in enumerate(frames))


def journal(ref,e):
    v=ref.views[e-1]
    return b'DFQraw01'+source_journal(ref.policy,v.size,e,v.chain)+v.raw+v.wire()[72:]+ref.history.at(e).root


def parse(data,policy):
    r=Reader(data)
    require(r.take(16)==b'DFQraw01CPCARRY1' and r.take(32)==policy,'unregistered mapper or publication mode')
    end,e,chain,raw=r.number(8),r.number(4),r.take(32),r.take(32)
    pin=Pin(*(r.number(8) for _ in range(4)),r.take(32),r.take(32))
    hist=r.take(32);r.done()
    require(0<end and 0<e and pin.through<=end,'invalid source clock')
    return e,View(end,raw,chain,pin),hist


def receive(case,questions,packet):
    _,trust,_,_,notes=public(case)
    if questions and type(questions[0]) is int:questions=[questions]
    tag,seal,link,opens=decode(packet);require(tag==b'DFQserve' and len(questions)==len(opens),'wrong query set')
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'receipt';f.write_bytes(seal)
        claim=verified_journal(HOST,(AREA/'approved'/case/'source.id').read_text().strip(),f)
    e,now,hist=parse(claim,trust.policy)
    signed,_=signed_head.read_digest(trust.origin,now.size,now.raw,link,notes)
    answers=[]
    for q,(data,path,proof,bodies,sides) in zip(questions,opens,strict=True):
        i,n,root,k,lo,hi,last,strict=q if len(q)==8 else [*q,False]
        require(type(i) is int and 1<=i<=e and type(strict) is bool,'wrong old checkpoint')
        if i==e:
            require(data is None and not path,'unnecessary terminal disclosure')
            v=now
        else:
            r=Reader(data);v=View.read(r);r.done()
            require(type(path) is bytes and not len(path)%32,'invalid joint calendar')
            verify_inclusion(e,i-1,v.atom(i),hist,tuple(path[j:j+32] for j in range(0,len(path),32)))
        require((n,root)==(v.size,v.raw),'different caller-requested signed raw prefix')
        result=read(v.pin,'frequency',n,k,lo,hi,proof,bodies,latest=last)
        if strict and result:
            require(type(sides) is bytes and not len(sides)%32,'invalid native raw path')
            verify_raw_records(n,root,tuple(p for p,_ in result),tuple(bodies),tuple(sides[j:j+32] for j in range(0,len(sides),32)))
        else:require(not sides,'unrequested original siblings')
        answers.append([[p,b] for p,b in result])
    return [signed,answers]


if __name__=='__main__':
    case,q,*mode=sys.argv[1:]
    packet=sys.stdin.buffer.read()
    if mode:
        require(mode==['--transport'],'unregistered packet framing')
        from ordered_catalog_cold_crossover import unpack
        packet=encode(unpack(packet))
    sys.stdout.buffer.write(encode(receive(case,decode(Path(q).read_bytes()),packet)))
