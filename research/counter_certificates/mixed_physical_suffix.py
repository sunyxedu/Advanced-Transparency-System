"""Raw-only issuer lag: genuinely resume the original machine after an earlier authenticated lookup cover."""

import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

import causal_cover_source as causal
from check_shared_window_service import open128
import compact_snapshot_hash as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
import mixed_earlier_cover as split
import mixed_source_frames as frames
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as ranks
import raw_window_replay as raw_queries
import shared_window_genesis_head as signed
import snapshot_hash_archive as index


def earlier(home,root):
    s=open128('go',temporary=root);m=flat.Material(s,index.Archive());c=causal.Stream(s,m,start=len(m.frames),stop=len(m.frames))
    image=bytes.fromhex((home/'causal-approved/causal_cover.id').read_text().strip());old=home/'go/128/online-128/receipt'
    ctx=[old.read_bytes(),verified_journal(s.host,s.images['ordinary'],s.receipts['ordinary']),caps.encode(s.signature)]
    return s,c,image,ctx


def form_tape(start,raw,padding,dictionary):
    require(type(padding) is int and 0<=padding<=1<<19,'bad selected source frame padding')
    require(type(dictionary) is bytes,'missing native source dictionary')
    body=b'CPCLASS1'+pack('>Q',start)+pack('<I',len(raw))+dictionary+b''.join(pack('<I',len(v))+v for v in raw)
    return b'\x01'+pack('>II',len(body),padding)+body+b'\x00'


def build(late,old,cover,qs,folder,explicit=False):
    s=late.s;cut=cover.bands[-1];end=late.frames.cuts[-1];raw=list(s.raw[cut.size:end.size]);p=folder/'hybrid-go144'
    from source_key_classes import partition
    dictionary=partition(s.labels[cut.size:end.size]).wire()
    require(form_tape(cut.size,raw,0,dictionary)==(p/'private.tape').read_bytes(),'the original physical cut also needs earlier pending inputs')
    normalized=[(route(k),lo,hi,last) for _,_,k,lo,hi,last in qs]
    fresh=sorted((route(k),cut.size+i,TreeHash.leaf(v)) for i,(v,labels) in enumerate(zip(raw,s.labels[cut.size:],strict=True)) for k in set(labels))
    early,_,_=split.partition(normalized,fresh,cut.size);view=cover.layouts[-1]
    part=compact.compact(view.head,early,view.prove(early,old.raw)) if early else None
    pins,_,_=raw_queries.sizes(qs);pins[cut.size]=s.tree.at(cut.size).root;pins[end.size]=end.raw
    points=list(range(cut.size,end.size));links=bytearray();ranks._raw_packet(s.tree.at(end.size),ranks._params(end.size,pins),points,pins,links)
    note=signed.prove(s.trust.origin,s.signature,s.tree,end.size,s.notes,digest_only=True)
    advice=frames.annotation(late,end.epoch-1) if explicit else None
    return [b'MXstate1',end.size,end.raw,note,bytes(links),raw,advice,[0,dictionary if explicit else None],part],[(p/'single-prefix.bin').read_bytes(),(p/'memory.delta').read_bytes()]


def open_earlier(s,image,ctx):
    prior=caps.encode([ctx[0],ctx[1],caps.decode(ctx[2])]);(end,_,_,_),_=causal.opened('ordinary',s.trust,image,s.images['ordinary'],s.host,s.notes,[],prior)
    return end


def read(s,qs,origin,packet,state,program,tool,*,terminal_receipt=None):
    require(type(packet) is list and len(packet)==9 and packet[0]==b'MXstate1','bad original running-state response')
    require((terminal_receipt is None and type(state) is list and len(state)==2 and all(type(v) is bytes for v in state))
            or (type(terminal_receipt) is bytes and state is None),'unknown original source authority')
    _,n,claimed,note,links,raw,advice,config,early_proof=packet
    require(type(config) is list and len(config)==2,'unrecognized stock frame advice');pad,dictionary=config
    require(type(raw) is list and len(raw)==n-origin.size and 0<len(raw)<=1<<20 and all(type(v) is bytes for v in raw),'bad original suffix scope')
    size,official=signed.read_digest(s.trust.origin,n,claimed,note,s.notes)
    pins,upper,_=raw_queries.sizes(qs);require(upper<=n and pins.setdefault(origin.size,origin.raw)==origin.raw and pins.setdefault(n,claimed)==claimed,'disconnected original raw pin')
    points=list(range(origin.size,n));h={i:TreeHash.leaf(v) for i,v in zip(points,raw,strict=True)}
    r=Reader(links);raw_joins=ranks._read_raw(n,ranks._params(n,pins),points,pins,h,r);r.done()
    classes=[] if terminal_receipt is None else None
    rows,_,expected=frames.derive(s,origin.size,raw,[len(raw)],origin.chain,origin.epoch,advice,h,native_classes=classes)
    if terminal_receipt is not None:
        require(pad==0 and dictionary is None,'irrelevant live frame advice in terminal source proof')
    elif advice is None:
        require(dictionary is None and len(classes)==1,'surplus candidate source class dictionary');dictionary=classes[0]
    with TemporaryDirectory() as tmp:
        p=Path(tmp)
        if terminal_receipt is None:
            (p/'single-prefix.bin').write_bytes(state[0]);(p/'memory.delta').write_bytes(state[1]);(p/'private.tape').write_bytes(form_tape(origin.size,raw,pad,dictionary));(p/'expected.journal').write_bytes(expected)
            proc=subprocess.run([tool,'verify-one',s.trust.raw_image.hex(),program,'19','80000000000',p],capture_output=True)
            require(proc.returncode==0,'the bound original machine disagrees with the tail proposal: '+proc.stderr.decode(errors='replace'))
            actual=json.loads(proc.stdout);require(bytes.fromhex(actual['execution']['journal'])==expected,'wrong actual halted original journal')
        else:
            f=p/'terminal.receipt';f.write_bytes(terminal_receipt)
            require(verified_journal(s.host,s.trust.raw_image.hex(),f)==expected,'the later genuine source contradicts the guess')
            actual=None
    norm=[(route(k),lo,hi,last) for _,_,k,lo,hi,last in qs];early,uses,late=split.partition(norm,rows,origin.size)
    if early:before=index.read(origin.active_band,early,early_proof)
    else:require(early_proof is None,'unused earlier proof');before=()
    result=tuple((before[j] if j is not None else ())+tuple((p,raw[p-origin.size]) for p in tail) for j,tail in zip(uses,late,strict=True))
    return result,dict(physical=actual,raw_joins=raw_joins,signed_size=size,signed_root=official.hex(),suffix=origin.size,
                       prefix_requests=len(early),prefix_outputs=sum(len(before[i]) for i in uses if i is not None),suffix_outputs=sum(map(len,late)),source_journal=expected.hex())
