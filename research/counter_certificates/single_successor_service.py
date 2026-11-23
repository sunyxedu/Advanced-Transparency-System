"""Cold successor-chain services for genuine native issuer pins and arbitrary historical original windows."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
from shared_window_service import pack_questions,read_questions,release
import shared_window_codec as codec
import snapshot_window_service as windows
import single_successor_index as index
import single_successor_source as src
import successor_global_batch as global_batch
import rolling_window_proof as rolling
from successor_rank_layout import Shape,link_read
from vindex_history import digest, uint


def jobs(normalized):
    result=defaultdict(list)
    for k,lo,hi,last in normalized:result[k].append((lo,hi,last))
    return result


def build(s,a,kind,q,mode):
    end=len(s.views[kind])-1
    ids=sorted({end,*(x[0] for x in q)})
    native={i:s.views[kind][i] for i in ids}
    n,h,_=release(kind,native[end])
    normalized,pins=windows.parameters(kind,s.sources[kind],native,q,n,h)
    wire=bytearray();ranks._raw_packet(s.tree.at(n),ranks._params(n,pins),(),pins,wire)
    if mode in ('rolling', 'rolling-fixed'):
        body=rolling.build(a,jobs(normalized),s.raw,widen=mode=='rolling')
    elif mode=='per-key':
        body=a.key_batch(jobs(normalized),s.raw)
    else:
        body=global_batch.build(a,jobs(normalized),s.raw,optimized=mode=='optimal')
    return [b'SCwindow',s.catalogues[kind].prove(ids),bytes(wire),body]


def read(approval,q,proof):
    if type(proof) is list and proof and proof[0]==b'SColdwin':
        from old_successor_windows import read as read_old
        return read_old(approval,q,proof)
    original=approval.native
    require(type(proof) is list and len(proof)==4 and proof[0]==b'SCwindow','wrong successor window')
    _,hist,raw,body=proof
    end=original.anchor.last
    ids=sorted({end.epoch,*(r[0] for r in q)})
    views,clocks=issued.verify_with_clocks(original.native,ids,hist)
    n,h,_=release(original.kind,views[end.epoch])
    require((n,h,clocks[end.epoch])==(end.size,end.raw,end.chain),'different original terminal pin')
    normalized,pins=windows.parameters(original.kind,original.native,views,q,n,h)
    r=Reader(raw);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},r);r.done()
    if approval.name=='per-key':
        ans,work=index.read_key_batch(approval.n,approval.keys,approval.vector,approval.terminals,jobs(normalized),body,n)
    elif approval.name=='global' and type(body) is list and body and body[0]==rolling.TAG:
        ans,work=rolling.read(approval.n,approval.vector,jobs(normalized),body,n)
    else:
        ans,work=global_batch.read(approval.n,approval.vector,jobs(normalized),body,n,optimized=approval.name=='optimal')
    return tuple(ans[k,lo,hi,last] for k,lo,hi,last in normalized),work


@dataclass(frozen=True)
class Installed:
    trust:object
    source:str
    bh:str
    native:str
    host:Path
    notes:Path


def installed(case,kind):
    store,trust,_,_,_,notes=config(case)
    cfg=store.parent/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')
    return Installed(trust,(src.ROOT/'approved/successor_source.id').read_text().strip(),
        (src.BH/'approved/flat_sorted_source.id').read_text().strip(),cfg.read_text().strip(),
        Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'),notes)


def cold(case,kind,qfile,wire):
    require(kind in ('ordinary','grouped'),'unknown native role')
    conf=installed(case,kind)
    tag,receipt,encoded,fields=(caps.decode(brotli_bytes(wire[4:],compress=False)) if wire.startswith(b'QXbr') else codec.decode(wire))
    require(tag==b'QXsucc01' and type(fields) is list and len(fields)==4,'wrong single-successor envelope')
    mode,parent,prior,proof=fields
    require(type(mode) is int and 0<=mode<len(src.NAMES),'wrong successor policy')
    req=codec.decode(qfile);signed=caps.decode(encoded)
    held=None
    if req[0]==b'SCrankQ1':
        _,epoch,n,h,aux,low,high=req
        require(mode in (0,2),'a per-key chain cannot authenticate cross-key sorted ranks')
        q=[[epoch,n,h,b'public-terminal-rank-input',0,0,False,aux]]
    elif req[0]==b'SColdQ01':
        require(mode==1 and len(req)==4 and type(req[2]) is list and uint(req[3]),'bad pinned old-occurrence query')
        q=read_questions(req[1])
        require(all(type(row) is list and len(row)==2 and uint(row[0]) and digest(row[1]) for row in req[2]),
                'invalid old-occurrence pin')
        held=dict(req[2])
        require(len(held)==len(req[2]),'duplicate old-occurrence pin')
    else:q=read_questions(req)
    with TemporaryDirectory() as temp:
        f=Path(temp)/'source.receipt';f.write_bytes(receipt)
        image=(src.ROOT/'optimal-approved/successor_source.id').read_text().strip() if mode==2 else conf.source
        a=src.accept(kind,conf.trust,image,conf.bh,conf.native,conf.host,conf.notes,
                     f,parent,prior,signed,q,src.NAMES[mode])
    if req[0]==b'SCrankQ1':
        end=a.native.native[1]
        v=end.state if kind=='ordinary' else end.cut
        require((end.index,v.size,v.raw,end.state.mapping if kind=='ordinary' else end.root)==
                (epoch,n,h,aux),'different native rank-snapshot pin')
        target=a.vector;optimized=mode==2
        if type(proof) is list and len(proof)==3 and proof[0]==b'SCbridge':
            require(mode==0,'unexpected additional rolling root')
            target=link_read(target,Shape.make(a.n,False),Shape.make(a.n,True),proof[1])
            proof=proof[2];optimized=True
        result=index.read_rank(a.n,target,low,high,proof,n,optimized=optimized)
        return [(k.to_bytes(32,'big'),p,v) for k,p,v in result]
    if held is not None:
        from old_successor_windows import read as read_old
        return read_old(a,q,proof,held=held,extra_limit=req[3])[0]
    return read(a,q,proof)[0]
