"""Check selective disclosure against real issuer roots and compare all key/frame mixtures on reproducible demands."""

import argparse
from dataclasses import replace
from hashlib import sha256
from fractions import Fraction
from itertools import combinations, product
import json
from pathlib import Path
from random import Random

from check_shared_issuance_cover import reject
from check_shared_window_service import open128
from ct_balance_log import route
import external_prefix_caps as caps
import manifest_cover_plan as cover
import manifest_row_column as mixed
import manifest_window_control as full
import ordered_manifest_suffix as suffix
import selective_manifest_frame as frame
import shared_issuance_cover as issuances
import shared_manifest_source as original
from shared_window_codec import encode
from shared_window_service import Prover, release


def subsets(seq):
    seq=list(seq)
    for n in range(len(seq)+1):
        for value in combinations(seq,n):
            yield frozenset(value)


def theory():
    cuts=0
    for prices in product((0,2,7),repeat=4):
        rows={0:prices[0],1:prices[1]}
        frames={2:prices[2],3:prices[3]}
        for local in product((None,1,4),repeat=4):
            cells=dict(zip(product(rows,frames),local))
            rs=[(3,[0,1])]
            fs=[(1,[2,3])]
            p=cover.solve(rows,frames,cells,row_shared=rs,frame_shared=fs)
            candidates=[]
            for a,b in product(subsets(rows),subsets(frames)):
                rem=[v for (k,e),v in cells.items() if k not in a and e not in b]
                if None not in rem:
                    candidates.append(sum(rows[k] for k in a)+sum(frames[e] for e in b)+sum(rem)
                                      +3*bool(a)+bool(b))
            assert p.price==min(candidates)
            reject(lambda:cover.verify(rows,frames,cells,replace(p,price=p.price+1),row_shared=rs,frame_shared=fs))
            cuts+=1
    # In the edge-to-row reduction every original graph edge forces one P-cost band.
    # If neither of its vertex columns is chosen both bands are needed.
    vertices=range(4)
    possible=list(combinations(vertices,2))
    graphs=0
    for graph in subsets(possible):
        best=min(len(v) for v in subsets(vertices) if all(u in v or w in v for u,w in graph))
        totals=[]
        for chosen in subsets(vertices):
            cost=len(chosen)
            for u,v in graph:
                points=[i for i in (2*u,2*u+1,2*v) if i%2 or i//2 not in chosen]
                price,_=cover.intervals(points,[(2*u,2*u+1,5),(2*u+1,2*v,5)])
                cost+=price
            totals.append(cost)
        assert min(totals)==5*len(graph)+best
        graphs+=1
    rng=Random(72)
    nested=0
    for _ in range(800):
        rows={i:[0,rng.randrange(9),rng.randrange(9)] for i in range(2)}
        frames={i:[0,rng.randrange(9),rng.randrange(9),rng.randrange(9)] for i in range(2)}
        demands={(i,j):(1+rng.randrange(2),1+rng.randrange(3),rng.choice((None,1,4,9)))
                 for i,j in product(rows,frames)}
        chosen=cover.nested(rows,frames,demands)
        brute=[]
        for R,F in product(product(range(3),repeat=2),product(range(4),repeat=2)):
            local=[price for (k,e),(a,b,price) in demands.items() if R[k]<a and F[e]<b]
            if None not in local:
                brute.append(sum(rows[k][j] for k,j in enumerate(R))+sum(frames[k][j] for k,j in enumerate(F))+sum(local))
        assert chosen.price==min(brute)
        nested+=1
    caches=0
    for n in range(1,10):
        for a,b in ((0,1),(1,3),(1,1),(3,1)):
            d=suffix.distances(n,a,b)
            assert d[-1]==n
            eligible=[s for s in subsets(range(1,n)) if all(any(r<=q<=r+r*a//b for q in s|{n})
                                                             for r in range(1,n+1))]
            assert len(d)-1==min(map(len,eligible))
            caches+=1
    points={0:[0,1,2],1:[0,2]}
    band={0:[(0,1,1),(1,2,1)],1:[(0,2,1)]}
    half=Fraction(1,2)
    lower,rounded,_,_=cover.round_fractional(points,{0:1,1:20,2:1},band,
               {0:half,1:0,2:half},{0:[half,half],1:[half]},{(k,e):half for k,d in points.items() for e in d})
    assert lower==Fraction(5,2) and rounded==3
    return dict(primal_dual_instances=cuts,nested_flow_instances=nested,vertex_cover_reductions=graphs,
                optimal_chain_cache_instances=caches,odd_cycle_linear_optimum=str(lower),odd_cycle_rounded=rounded)


def frame_checks(data,kind,source,cert,manifests):
    ids=range(len(manifests)+1)
    full=issuances.verify_with_clocks(source,ids,cert.prove(ids))
    cases=0
    for e,m in enumerate(manifests,1):
        for selected in ((e,),tuple(range(e+1))):
            views,clocks=issuances.verify_with_clocks(source,selected,cert.prove(selected))
            for payloads in ({},{p:data.raw[p] for p in range(m.base,m.base+m.count)}):
                routes=[k for k,_ in m.rows]
                w=frame.encode(source,views,clocks,e,m,routes,payloads,previous_clock=full[1][e-1])
                result=frame.verify(source,views,clocks,e,w,routes,payloads)
                assert (result.lo,result.hi,result.rows)==(m.base,m.base+m.count,m.rows)
                for i in range(0,len(w),31):
                    bad=w[:i]+bytes([w[i]^1])+w[i+1:]
                    reject(lambda:frame.verify(source,views,clocks,e,bad,routes,payloads))
                reject(lambda:frame.verify(source,views,clocks,e,w+b"!",routes,payloads))
                cases+=1
        if kind=="grouped" and m.rows:
            views,clocks=full
            known={route(name):name for labels in data.labels for name in labels}
            names=[known[k] for k,_ in m.rows]
            s=suffix.Archive(source,views,e,m,names)
            queries=sorted(set(names)|{b"!absent",b"~absent"})
            for n in range(1,len(m.rows)+1):
                for guard in (False,True):
                    w=s.prove(n,queries,{},name_guard=guard)
                    seen=suffix.verify(source,views,e,w,queries,{},ordered_scope=source[0].scope)
                    assert seen.frame.rows==m.rows[-n:]
                    for name in queries:
                        expected=name not in names and (n==len(m.rows) or guard and name>=names[-n])
                        assert seen.excludes(name)==expected
                    if guard and n<len(m.rows):
                        reject(lambda:suffix.verify(source,views,e,w,queries,{}))
                    reject(lambda:suffix.verify(source,views,e,w[:-1],queries,{},ordered_scope=source[0].scope))
                    cases+=1
                lone={e:views[e]}
                w=s.prove(n,queries,{},single_cut=True)
                seen=suffix.verify(source,lone,e,w,queries,{},ordered_scope=source[0].scope)
                assert seen.frame.rows==m.rows[-n:] and seen.complete==(n==len(m.rows))
                changed=w[:20]+bytes([w[20]^1])+w[21:]
                reject(lambda:suffix.verify(source,lone,e,changed,queries,{},ordered_scope=source[0].scope))
                cases+=1
            if len(m.rows)>1:
                known=(b"!absent",b"~absent")
                proof=s.prove(1,known,{})
                out=suffix.verify(source,views,e,proof,known,{},ordered_scope=source[0].scope)
                assert out.first_name==names[-1] and out.excludes(known[-1]) and not out.excludes(known[0])
                cases+=1
    return cases


def scenarios(data,kind,manifests, *, include_all,suffix_cohorts=False,prefix_cohorts=False):
    requests=data.requests[kind]
    states=data.views[kind]
    names=sorted({q[3] for q in requests})
    frequencies={name:0 for name in names}
    for labels in data.labels:
        for name in set(labels):
            if name in frequencies:
                frequencies[name]+=1
    absent=next(k for k in names if not frequencies[k])
    frequent=max(names,key=lambda k:frequencies[k])
    def request(e,name):
        n,h,aux=release(kind,states[e])
        return [e,n,h,name,manifests[e-1].base,n,False,aux]
    if suffix_cohorts or prefix_cohorts:
        from math import isqrt
        source_names={route(name):name for labels in data.labels for name in labels}
        for e,m in enumerate(manifests,1):
            ordered=[source_names[k] for k,_ in m.rows]
            assert ordered==sorted(ordered)
            if not ordered:
                continue
            for length in sorted({1,max(1,isqrt(len(ordered))),max(1,len(ordered)//2)}):
                cohort=ordered[-length:] if suffix_cohorts else ordered[:length]
                label="suffix" if suffix_cohorts else "prefix"
                q=[request(e,k) for k in cohort]
                q.extend(request(i,absent) for i in range(1,len(manifests)+1))
                yield f"{label}-{e}-{length}",q
        return
    for dense in range(1,len(manifests)+1):
        for label,hot in (("absent",absent),("frequent",frequent)):
            q=[request(dense,k) for k in names]
            q.extend(request(e,hot) for e in range(1,len(manifests)+1) if e!=dense)
            yield f"epoch-{dense}-{label}",q
    if include_all:
        yield "all",requests


def run(case, kind, temporary, include_all, suffix_cohorts=False,prefix_cohorts=False):
    d=open128(case,temporary=temporary)
    frames=original.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    cert=d.catalogues[kind]
    source=d.sources[kind]
    index=d.ordinary if kind=="ordinary" else d.grouped
    prover=Prover(kind,source,index,d.views[kind],cert,d.tree,d.raw,d.labels)
    checked_frames=frame_checks(d,kind,source,cert,frames)
    source_file=temporary/"recursive-source-2026-11-20"/("source-"+case)/str(len(frames))/"source.receipt"
    carry=original.authenticate(d.trust,source_file,d.host)
    native_context=len(caps.encode([d.receipts[kind].read_bytes(),d.signature]))
    bare_context=len(caps.encode([source_file.read_bytes(),d.signature]))
    reports={}
    for name,qs in scenarios(d,kind,frames,include_all=include_all,
                             suffix_cohorts=suffix_cohorts,prefix_cohorts=prefix_cohorts):
        menu=mixed.Menu(kind,source,prover,frames,qs)
        plan,cut=menu.mincut()
        candidates={"row":menu.bands(set()),"frame":menu.bands(set(menu.columns)),
                    "local":menu.packet([menu.local[c] for c in sorted(menu.local)]),"mincut":cut}
        subplan=None
        if kind=="grouped":
            subplan,candidates["nested"]=menu.nested()
        best,wire_best,additive_count=None,None,0
        for epochs in subsets(menu.columns):
            packet=menu.bands(epochs)
            price=len(packet[-1])
            compressed=len(encode(packet)[0])
            additive_count+=1
            if best is None or price < best[0]:
                best=(price,tuple(sorted(epochs)),packet)
            if wire_best is None or compressed < wire_best[0]:
                wire_best=(compressed,tuple(sorted(epochs)),packet)
        candidates["interval"]=best[2]
        candidates["transport"]=wire_best[2]
        correct=[tuple((i,d.raw[i]) for i in prover.hits(k,lo,hi,last)) for _,_,_,k,lo,hi,last,_ in qs]
        tested={}
        prices={}
        for shape,packet in candidates.items():
            identity=sha256(caps.encode(packet)).digest()
            if identity not in tested:
                assert mixed.verify(kind,source,qs,packet,ordered_scope=d.trust.rules().scope)==correct
                tested[identity]=len(encode(packet)[0])
            prices[shape]=dict(additive=len(packet[-1]),transport=tested[identity],
                               cold=native_context+tested[identity])
        table=full.produce(kind,qs,frames,d.raw,d.labels,d.tree,source,menu.views)
        assert full.verify(kind,carry,d.signature,qs,table,d.notes)==correct
        table_size=len(encode(table)[0])
        replay_size=len(encode(prover.replay(qs))[0])
        reports[name]=dict(requests=len(qs),cells=len(menu.cells),keys=len(menu.key_cells),frames=len(menu.columns),
             prices=prices,certified_flow=plan.price,selected_key_ids=sorted(plan.rows),
             selected_columns=sorted(plan.frames),local_count=len(plan.cells),interval_columns=best[1],
             best_compressed_columns=wire_best[1],enumerated_frame_sets=additive_count,
             materialized_source_cold=bare_context+table_size,index_source_replay_cold=native_context+replay_size,
             body_bytes=sum(map(len,menu.payloads.values())))
        if subplan is not None:
            reports[name]["nested_native_levels"]={str(k):j for k,j in subplan.rows.items() if j}
            reports[name]["source_suffix_lengths"]={str(e):j for e,j in subplan.frames.items() if j}
    return dict(source=case,kind=kind,verified_original_frame_openings=checked_frames,
                native_context=native_context,bare_context=bare_context,reports=reports)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("action",choices=("theory","sabre","go"))
    cli.add_argument("--kind",choices=("ordinary","grouped"),default="grouped")
    cli.add_argument("--temporary",type=Path,default=Path("tmp"))
    cli.add_argument("--all",action="store_true")
    cohorts=cli.add_mutually_exclusive_group()
    cohorts.add_argument("--suffix-cohorts",action="store_true")
    cohorts.add_argument("--prefix-cohorts",action="store_true")
    a=cli.parse_args()
    print(json.dumps(theory() if a.action=="theory" else run(a.action,a.kind,a.temporary,a.all,
                                                            a.suffix_cohorts,a.prefix_cohorts),sort_keys=True))
