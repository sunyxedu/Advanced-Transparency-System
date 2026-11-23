"""Fresh original-window reads from selective geometry with original RFC body openings and a native BI ambiguity fallback."""

from types import SimpleNamespace

from dual_issuer_selective import public_rows,raw_pins
from dual_issuer_views import verify_views
import geometry_margin_source as geo
from multihead_anchor_forest import Planner
from original_anchor_stock_batch import close_source
from packed_digit_runs import require
import scaled_go_rank_control as rank
from ct_balance_log import route


def definite(history,epoch,lo,hi,last):
    possible=[];known=[]
    for e,f,l,c in history:
        if e>epoch or l<lo or hi<=f or lo>=hi:continue
        if c==l-f+1:
            a,b=max(f,lo),min(l+1,hi)
            if last:known.append(b-1)
            else:known.extend(range(a,b))
        else:
            if lo<=f<hi:known.append(f)
            if lo<=l<hi:known.append(l)
            if c>2:possible.append((f+1,l))
    lower=max(lo,known[-1]+1) if last and known else lo
    if any(max(a,lower)<min(b,hi) for a,b in possible):return None
    return tuple(known[-1:] if last else known)


def annotated(q,by_key):
    answers=[];unresolved=[];U=set()
    for j,record in enumerate(q):
        epoch,key,_,_,_,_,_,_,lo,hi,last=record;result=definite(by_key[geo.key_bytes(route(key))],epoch,lo,hi,last)
        answers.append(result)
        if result is None:unresolved.append(j)
        else:U.update(result)
    return answers,unresolved,sorted(U)


def rank_context(q):
    views=public_rows(q);indices=sorted(views);ids={e:i for i,e in enumerate(indices)}
    from checkpoint_service import State
    states={ids[e]:State(n,raw,bi) for e,n,raw,bi,bg in views.values()}
    original=[[ids[e],pin,praw,key,l,h,last,bi] for e,key,n,raw,bi,bg,pin,praw,l,h,last in q]
    return states,indices,original


def make(archive,source,req,views_tree):
    rows=public_rows(req);e=max(rows);f=archive.frames[e];keys=[geo.key_bytes(route(q[1])) for q in req]
    kw=geo.key_proof(archive,e,keys);by=geo.read_keys(f,keys,kw)
    domains=archive.residuals[e];zero=not domains[0] and not domains[1]
    base=None if (e==0 or e-1 in rows) else f.base;fields=None if zero else [f.columns,f.types]
    head=[geo.dual.prove_views(views_tree,rows),archive.frame_proof([e]),base,fields,kw]
    ans,other,U=annotated(req,by);known,bridges=raw_pins(req,None,source.tree);close_source(known)
    planner=Planner(U,known,());plan=planner.solve(use_lists=False);extras=[source.tree.at(a+n).subroot(a,n) for a,n in plan.words]
    fallback=None
    if other:
        states,indices,original=rank_context([req[j] for j in other])
        selected=SimpleNamespace(native=[source.ordinary.native[i] for i in indices],versions=source.ordinary.versions)
        fallback,_=rank.emit(selected,states,source.tree,source.raw,original,'rank-final')
    # No native posting output is treated as verified until the selected original roots and all actual raw bodies are checked.
    body=[bridges,[source.raw[p] for p in U],plan.ragged,extras,fallback]
    return (head,body),dict(application_queries=len(req),distinct_raw_definite=len(U),ambiguous_queries=len(other),
        raw_words=len(extras),directory_bytes=len(kw),frame_auth_bytes=len(head[1]),dual_auth_bytes=len(head[0]),geometry_keys=len(set(keys)))


def read(source,q,packet):
    rows=public_rows(q);head,body=packet;old,frame_path,pbase,anon,kw=head;bridges,records,flags,words,fallback=body
    verify_views(SimpleNamespace(epochs=source.epochs,views=source.views),rows.values(),old)
    e=max(rows);_,end,root,_,_=rows[e]
    if e==0 or e-1 in rows:
        require(pbase is None,'superfluous immutable base');base=rows[e-1][1] if e else 0
    else:base=pbase
    require(type(base) is int and 0<=base<=end,'invalid source frame extent')
    columns,types=geo.residual_hashes(end-base,(),()) if anon is None else anon
    (count,directory),provisional=geo.reconstruct_keys(e,end,[geo.key_bytes(route(row[1])) for row in q],kw)
    frame=geo.Frame(e,base,end-base,root,count,directory,columns,types);geo.open_frames(source,[frame],frame_path)
    ans,other,U=annotated(q,provisional);require(len(U)==len(records) and all(type(b) is bytes for b in records),'bad original payload count')
    actual=dict(zip(U,records));known,_=raw_pins(q,bridges);close_source(known)
    planner=Planner(U,known,());plan=planner.candidate((),flags);require(plan is not None,'invalid original opening schedule')
    planner.verify(plan,actual,known,(),words)
    optional={}
    if other:
        states,_,native=rank_context([q[j] for j in other]);replies,_=rank.answer(states,native,fallback);optional=dict(zip(other,replies,strict=True))
    else:require(fallback is None,'unused ambiguous-geometry witness')
    return tuple(tuple(optional[i]) if seq is None else tuple((p,actual[p]) for p in seq) for i,seq in enumerate(ans))
