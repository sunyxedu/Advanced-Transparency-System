"""Price independent starting phases and corrected original mapper output across a subsequence of frames."""

from hashlib import sha256
from pathlib import Path

from check_ct_certified_service import policy
from compact_manifest_projection import natural
from ct_semantic_index import varint
import external_prefix_caps as caps
from licensed_record_projection import patch_labels
from monotone_graph import Reader
from packed_digit_runs import require


TAG=b'MRphase1'
MAX_WARMUP=8


def _blocks(ends,chosen):
    return [range(ends[i-1] if i else 0,ends[i]) for i in sorted(chosen)]


def forecasts(blocks,records,mapper,approved,phase):
    if phase==0:
        for _ in blocks:
            yield {}
        return
    require(mapper is not None and sha256(Path(mapper[1]).read_bytes()).digest()==approved,'unapproved predictor')
    with policy(*mapper,approved) as run:
        count=phase-1
        if count:
            require(len(run([b'']*count))==count,'incomplete predictor warmup')
        for span in blocks:
            predicted={}
            for a in range(span.start,span.stop,256):
                ids=range(a,min(a+256,span.stop))
                values=run([records[p] for p in ids])
                require(len(values)==len(ids),'incomplete predicted original frame')
                predicted.update((p,set(v)) for p,v in zip(ids,values,strict=True))
            yield predicted


def _patch(q,n,span,predicted,truth):
    if all(predicted.get(p,set())==set(truth[p]) for p in span):
        return b''
    return caps.encode(patch_labels(q,n,span,predicted,truth=truth))


def _header(length,phase,changed):
    return varint(length)+bytes([2*phase+int(changed)])


def optimize(lengths,phases,patches,*,start_price=0,step_price=0):
    """Exact shortest path for additive bytes and optional per-instance/per-mapper-call prices."""
    require(type(start_price) is int and start_price>=0 and type(step_price) is int and step_price>=0,
            'invalid prediction work price')
    m=len(lengths)
    best=[None]*(m+1)
    best[0]=(0,0,0,0)
    parent=[None]*(m+1)
    for a in range(m):
        require(best[a] is not None,'missing explicit predictor fallback')
        for phase in phases:
            encoded=rows=0
            changed=False
            for b,data in enumerate(patches(a,m,phase),a+1):
                require(b<=m,'too many forecast frames')
                rows+=lengths[b-1]
                encoded+=len(varint(len(data)))+len(data)
                changed=changed or bool(data)
                cost=len(_header(b-a,phase,changed))+(encoded if changed else 0)
                calls=rows+phase-1 if phase else 0
                starts=int(bool(phase))
                score=(best[a][0]+cost+starts*start_price+calls*step_price,
                       best[a][1]+cost,best[a][2]+starts,best[a][3]+calls)
                if best[b] is None or score<best[b]:
                    best[b]=score
                    parent[b]=a,phase
    edges=[]
    b=m
    while b:
        a,phase=parent[b]
        edges.append((a,b,phase))
        b=a
    return best[m],list(reversed(edges))


def make(ends,chosen,records,truth,q,mapper,approved,*,max_warmup=0,start_price=0,step_price=0):
    require(type(max_warmup) is int and 0<=max_warmup<=MAX_WARMUP,'invalid predictor phase budget')
    blocks=_blocks(ends,chosen)
    def patches(a,b,phase):
        try:
            for span,predicted in zip(blocks[a:b],forecasts(blocks[a:b],records,mapper,approved,phase),strict=True):
                yield _patch(q,ends[-1],span,predicted,truth)
        except (ValueError,RuntimeError,BrokenPipeError,AssertionError):
            if not phase:
                raise
            # A speculative transition may trap. Already completed prefixes remain candidates.
    score,edges=optimize([len(span) for span in blocks],range(max_warmup+2),patches,
                         start_price=start_price,step_price=step_price)
    out=bytearray(TAG)
    for a,b,phase in edges:
        data=list(patches(a,b,phase))
        require(len(data)==b-a,'selected forecast trapped during emission')
        changed=any(data)
        out.extend(_header(b-a,phase,changed))
        if changed:
            for v in data:
                out.extend(varint(len(v))+v)
    require(len(out)==len(TAG)+score[1],'actual predictor operations have different wire cost')
    return bytes(out),dict(bytes=len(out),score=score[0]+len(TAG),starts=score[2],mapper_calls=score[3],runs=edges)


def read(ends,chosen,records,q,mapper,approved,data):
    r=Reader(data)
    require(r.take(len(TAG))==TAG,'incorrect boundary predictor program')
    blocks=_blocks(ends,chosen)
    labels={}
    at=0
    while at<len(blocks):
        n=natural(r)
        code=r.number(1)
        phase,changed=divmod(code,2)
        require(0<n<=len(blocks)-at and phase<=1+MAX_WARMUP,'invalid forecast length or phase')
        spans=blocks[at:at+n]
        any_patch=False
        for span,predicted in zip(spans,forecasts(spans,records,mapper,approved,phase),strict=True):
            length=natural(r) if changed else 0
            if length:
                any_patch=True
                delta=caps.decode(r.take(length))
                predicted=patch_labels(q,ends[-1],set(span),predicted,wire=delta)
            labels.update((p,predicted.get(p,set())) for p in span)
        require(any_patch==bool(changed),'noncanonical empty forecast correction run')
        at+=n
    r.done()
    return labels
