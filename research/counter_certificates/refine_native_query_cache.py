"""Globally optimize linear models of true query cost on the entire minimum historical storage face."""

import argparse
import json
from time import process_time

import external_prefix_caps as cbor
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import AREA, NAMES
from lifetime_cache_frontier import hit_count, minimum_cache, missing_counts
from lifetime_query_chains import point_work
from native_path_prices import path_prices, permutation_prices
from native_query_coverage import Marginals, all_name_demand, certificate_groups, greedy_cache
from native_retention_flow import maximize_retained, verify_optimality
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import native_lifetimes, write_cache


def environment(case):
    name=NAMES[case]
    plan=NativePlan(LARGE if case=="go" else OLD/name/"dated")
    pins,rows,periods=native_lifetimes(plan)
    demand=all_name_demand(plan)
    active=missing_counts(periods,bytearray(len(rows)),plan.epochs)
    budgets=[v//4 for v in active]
    report=json.loads((AREA/case/"frontier.json").read_bytes())["profiles"]["quarter"]
    dates=report["certificate_dates"]
    must,never,_,_=certificate_groups(periods,dates,budgets)
    hard=pins|{rows[i] for i in must}
    skip=set(must)|set(never)
    optional=[i for i in range(len(rows)) if i not in skip]
    return plan,pins,rows,periods,demand,budgets,dates,hard,optional


def linear_terms(plan,demand,hard,rows,optional,marks,q):
    full=bytearray(len(plan.hashes))
    for i in optional:
        full[rows[i]]=marks[i]
    first,edge,low,tie,relaxed=path_prices(plan,demand,hard,full,q)
    return first,edge,[low[v] for v in rows],[tie[v] for v in rows],relaxed


def verify_certificate(case, blob=None):
    plan,pins,rows,periods,demand,budgets,dates,hard,optional=environment(case)
    file=AREA/case/"query-cost-certificate.cbor"
    schema,pin,reported,params,marks,atom,potentials,serving=cbor.decode(file.read_bytes() if blob is None else blob)
    require(schema==1 and pin==plan.identity and len(marks)==len(rows),"different original scope")
    mask=bytearray(serving)
    lower_primary=hit_count(periods,dates)-sum(budgets[t] for t in dates)
    require(len(mask)==len(rows) and all(b in (0,1) for b in mask) and sum(mask)==lower_primary
            and all(a<=b for a,b in zip(missing_counts(periods,mask,plan.epochs),budgets,strict=True)),
            "serving cache not a primal certificate")
    threshold,num,den=params
    require(type(threshold) is int and 0<threshold<=255 and 0<=num<=den and den>0
            and all(x<=threshold for x in marks),"invalid marginal pricing policy")
    first,edge,low,tie,_=linear_terms(plan,demand,hard,rows,optional,marks,threshold)
    weights=[den*a+num*b for a,b in zip(low,tie,strict=True)]
    check=verify_optimality(periods,budgets,weights,atom,potentials)
    dual=-(-(den*first+num*edge-check["retained_weight"])//den)
    work=point_work(plan,pins|{v for v,yes in zip(rows,mask,strict=True) if yes})
    actual=sum(r[1] for r in work)
    require(dual==reported and dual<=actual,"historical query cost outside certified range")
    return dual,actual


def run(case):
    folder=AREA/case
    plan,pins,rows,periods,demand,budgets,dates,hard,optional=environment(case)
    base=minimum_cache(periods,budgets)
    best,earlier=greedy_cache(plan,rows,periods,base,budgets,dates,demand,pins)
    start_cost=current=earlier["work"]
    trace=[]
    best_lower=-1
    best_witness=None
    start=process_time()

    def consider(candidate):
        nonlocal current,best
        retained=pins|{v for v,yes in zip(rows,candidate,strict=True) if yes}
        objective=Marginals(plan,demand,retained).cost
        if objective<current:
            best,current=bytearray(candidate),objective
        return objective

    physical={v:p for p,v in plan.id_by_old.items()}
    for reverse in (True,False):
        order=sorted(optional,key=lambda i:physical[rows[i]],reverse=reverse)
        order=[i for i in order if best[i]]+[i for i in order if not best[i]]
        gains=permutation_prices(plan,demand,hard,rows,order)
        candidate,check=maximize_retained(periods,budgets,gains,seed=best)
        before=current
        actual=consider(candidate)
        require(actual<=before,"modular lower savings model lost honest native query savings")
        trace.append(dict(method="permutation",descending=reverse,actual=actual,exact=check["exact_optimal"]))
    layers=[bytearray(best) for _ in range(4)]
    for round_no in range(5):
        q=len(layers)
        marks=bytes(map(sum,zip(*layers,strict=True)))
        first,edge,low,tie,relaxed=linear_terms(plan,demand,hard,rows,optional,marks,q)
        options=[(0,1),(1,2),(1,1)] if round_no in (0,4) else [(1,2)]
        local=None
        for num,den in options:
            weights=[den*a+num*b for a,b in zip(low,tie,strict=True)]
            candidate,check=maximize_retained(periods,budgets,weights,seed=best)
            lower=-(-(den*first+num*edge-check["retained_weight"])//den)
            actual=consider(candidate)
            require(lower<=current,"invalid global affine cost lower bound")
            if lower>best_lower:
                best_lower=lower
                best_witness=([q,num,den],marks,bytes(candidate),check["potentials"])
            trace.append(dict(method="path",round=round_no,price=[num,den],relaxed_numerator=relaxed,
                              denominator=q,global_lower=lower,atom_work=actual))
            if local is None or lower>local[0]:
                local=(lower,candidate,weights)
        _,candidate,weights=local
        index=min(range(q),key=lambda j:sum(w for w,flag in zip(weights,layers[j],strict=True) if flag))
        if layers[index]==candidate:
            break
        layers[index]=bytearray(candidate)
    params,marks,atom,potentials=best_witness
    blob=cbor.encode([1,plan.identity,best_lower,params,marks,atom,potentials,bytes(best)])
    certificate=folder/"query-cost-certificate.cbor"
    certificate.write_bytes(blob)
    dual,actual=verify_certificate(case)
    require((dual,actual)==(best_lower,current),"independent cost certificate differs")
    write_cache(plan,folder/"quarter-global",pins,rows,best)
    report=dict(initial=start_cost,feasible=current,flow_certified_lower=best_lower,partition_lower=earlier["lower_work"],
                candidate_words=sum(best),point_pairs=sum(s[2] for s in point_work(plan,pins)),
                witness_bytes=len(blob),cpu=process_time()-start,trace=trace)
    (folder/"query-refinement.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,start_cost,current,best_lower,round((current-best_lower)/max(current,1),4),flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=NAMES)
    cli.add_argument("--verify",action="store_true")
    args=cli.parse_args()
    if args.verify:
        print(verify_certificate(args.case))
    else:
        run(args.case)
