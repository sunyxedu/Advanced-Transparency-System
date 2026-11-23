"""Use only licensed anonymous frame types and a named key's true shape; unresolved questions use the original rank reader."""

from collections import defaultdict
from types import SimpleNamespace

from anonymous_margin_index import Anonymous
from ct_balance_log import route
from dual_issuer_selective import public_rows,raw_pins
import dual_issuer_views as dy
import geometry_margin_source as gs
from geometry_margin_windows import definite,rank_context
from multihead_anchor_forest import Planner
from original_anchor_stock_batch import close_source
from packed_digit_runs import require
import scaled_go_rank_control as native


def label_hint(table,frame,source):
    """Hints replace expensive class flow on complex inputs. The client always checks the scalar equality."""
    from margin_components import components
    from margin_inference import Margins
    obs=defaultdict(list);fan=[]
    for p,names in enumerate(source.labels[frame.base:frame.base+frame.width]):
        keys=set(names);fan.append(len(keys))
        for k in keys:obs[k].append(p)
    scope=Margins(fan,{k:(v[0],v[-1],len(v)) for k,v in obs.items()})
    act={k:tuple(p for p in obs[k] if a<=p<b) for k,(a,b,_) in scope.unknown.items()}
    kr,cp,_=components(scope,act);represent={}
    for k,typ in scope.unknown.items():represent.setdefault(typ,kr[k])
    a=[represent[typ] for typ in table.rows];b=[cp[p] for p in table.represent]
    ranks={x:i+1 for i,x in enumerate(sorted(set(a+b)))}
    return [ranks[x] for x in a],[ranks[x] for x in b]


def resolve(history,epoch,lo,hi,last,tables):
    values=[]
    order=reversed(history) if last else history
    for e,f,l,c in order:
        if e>epoch or l<lo or f>=hi or lo>=hi:continue
        direct=definite([(e,f,l,c)],epoch,lo,hi,last)
        if direct is None:
            if e not in tables:return None
            frame,table=tables[e]
            off=frame.base
            a,b=f+1-off,l-off;q=c-2
            require((a,b,q) in table.ids,'named key has no matching licensed type')
            points=table.answer((a,b,q),lo-off,hi-off,last=last)
            bound=[p for p in (f,l) if lo<=p<hi]
            if points is None:return None
            direct=tuple(sorted([*bound,*(off+p for p in points)]))
        if last and direct:return (direct[-1],)
        values.extend(direct)
    return tuple(values)


def decisions(req,by,tables):
    answers=[];fallback=[];bodies=set()
    for j,(e,name,n,raw,bi,bg,pin,praw,l,h,last) in enumerate(req):
        got=resolve(by[gs.key_bytes(route(name))],e,l,h,last,tables);answers.append(got)
        if got is None:fallback.append(j)
        else:bodies.update(got)
    return answers,fallback,sorted(bodies)


def make(archive,source,req,views_tree,*,use_quotient=True):
    public=public_rows(req);end=max(public);routes=[gs.key_bytes(route(q[1])) for q in req]
    keywire=gs.key_proof(archive,end,routes)
    selected=gs.read_keys(archive.frames[end],routes,keywire)
    active=set()
    if use_quotient:
        for e,name,n,raw,bi,bg,pin,praw,lo,hi,last in req:
            hs=selected[gs.key_bytes(route(name))]
            if definite(hs,e,lo,hi,last) is not None:continue
            for at,f,l,c in hs:
                if at<=e and max(f+1,lo)<min(l,hi) and c>2 and c<l-f+1:active.add(at)
    frames=[];tables={}
    for e in sorted(active|{end}):
        frame=archive.frames[e];runs,types=archive.residuals[e]
        extra=None;material=None
        if e in active:
            table=Anonymous(frame.width,runs,types);labels,_=table.solve(cap=100000)
            advice=None
            if labels is None:labels=advice=label_hint(table,frame,source)
            table.install(*labels);tables[e]=(frame,table)
            material=[runs,types] if advice is None else [runs,types,advice]
        if material is None:extra=None if not types and not runs else [frame.columns,frame.types]
        previous=public.get(e-1)
        base=None if e==0 or previous else frame.base
        size=None if e in public else [frame.base+frame.width,frame.raw]
        directory=None if e==end else [frame.keys,frame.directory]
        frames.append([e,base,size,directory,extra,material])
    proof=[dy.prove_views(views_tree,public),archive.frame_proof([v[0] for v in frames]),keywire,frames]
    answers,other,U=decisions(req,selected,tables)
    known,bridges=raw_pins(req,None,source.tree);close_source(known)
    fallback=None;paid={}
    if other:
        states,indices,old=rank_context([req[j] for j in other])
        subset=SimpleNamespace(native=[source.ordinary.native[i] for i in indices],versions=source.ordinary.versions)
        fallback,_=native.emit(subset,states,source.tree,source.raw,old,'rank-final')
        old_answers,_=native.answer(states,old,fallback)
        for row in old_answers:
            for p,b in row:paid[p]=b
    from ct_cold_disclosure import TreeHash
    for p,b in paid.items():known[p,1]=TreeHash.leaf(b)
    U=[p for p in U if p not in paid]
    planner=Planner(U,known,());plan=planner.solve(use_lists=False)
    words=[source.tree.at(a+n).subroot(a,n) for a,n in plan.words]
    body=[bridges,[source.raw[i] for i in U],plan.ragged,words,fallback]
    return [proof,body],dict(frame_tables=len(tables),geometry_path=len(keywire),fallback=len(other),
                             sources=len(U),prebound=len(paid),raw_words=len(words))


def read(authority,q,packet):
    (original,chain,kw,records),(bridges,raws,flags,words,fallback)=packet
    public=public_rows(q);dy.verify_views(authority,public.values(),original)
    end=max(public);require(end<=authority.covered,'geometry predates a requested issuer')
    routes=[gs.key_bytes(route(req[1])) for req in q]
    directory,selected=gs.reconstruct_keys(end,public[end][1],routes,kw)
    frames=[];tables={}
    for e,base,size,other_directory,opaque,material in records:
        require(type(e) is int and 0<=e<=end and (not frames or frames[-1].epoch<e),'bad original frame index')
        b=(0 if e==0 else public[e-1][1]) if base is None else base
        n,raw=public[e][1:3] if size is None else size
        if e in public:require((n,raw)==tuple(public[e][1:3]),'different issued raw origin')
        dr=directory if other_directory is None else other_directory
        if e==end:require(tuple(dr)==tuple(directory),'wrong terminal shape proof')
        require(n>=b and n<=authority.size,'bad original frame geometry')
        if material is None:
            hashes=tuple(opaque) if opaque is not None else gs.residual_hashes(n-b,(),())
        else:
            require(opaque is None,'conflicting residual witness')
            require(len(material) in (2,3),'invalid residual data')
            runs,types=material[:2];hashes=gs.residual_hashes(n-b,runs,types)
        f=gs.Frame(e,b,n-b,raw,*dr,*hashes);frames.append(f)
    require(frames and frames[-1].epoch==end,'missing terminal per-key geometry')
    gs.open_frames(authority,frames,chain)
    for f,v in zip(frames,records,strict=True):
        if v[-1] is not None:
            material=v[-1];runs,types=gs.read_residual(f,*material[:2]);table=Anonymous(f.width,runs,types)
            gs.partition_named(f,runs,types,selected)
            labels=material[2] if len(material)==3 else table.solve(cap=100000)[0]
            require(labels is not None,'oversized anonymous solver profile')
            table.install(*labels);tables[f.epoch]=(f,table)
    answers,other,U=decisions(q,selected,tables)
    known,_=raw_pins(q,bridges);close_source(known)
    optional={};body={}
    if other:
        states,_,old=rank_context([q[j] for j in other]);replies,_=native.answer(states,old,fallback)
        optional=dict(zip(other,replies,strict=True))
        from ct_cold_disclosure import TreeHash
        for row in replies:
            for p,b in row:
                require(body.setdefault(p,b)==b,'conflicting original body between checked queries')
                known[p,1]=TreeHash.leaf(b)
    else:require(fallback is None,'unneeded native fallback')
    U=[p for p in U if p not in body];require(len(raws)==len(U),'missing original raw results')
    actual=dict(zip(U,raws,strict=True));planner=Planner(U,known,());plan=planner.candidate((),flags)
    require(plan is not None,'wrong original source schedule');planner.verify(plan,actual,known,(),words)
    body.update(actual)
    return tuple(tuple(optional[i]) if ps is None else tuple((p,body[p]) for p in ps) for i,ps in enumerate(answers))
