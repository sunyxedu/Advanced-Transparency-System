"""Independently certify all uniform hash budgets and their storage inverses on original issued directories."""

import argparse
from dataclasses import asdict
import json
from random import Random
from time import process_time

from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import AREA, NAMES
from lifetime_cache_frontier import minimum_cache, missing_counts
from native_cache_envelope import budget_for_words, frontier, verify_frontier, words_for_budget
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import native_lifetimes


def exhaustive():
    rng = Random(482116)
    checked = 0
    for e in range(12):
        for _ in range(40):
            periods = []
            for _ in range(rng.randrange(32) if e else 0):
                a = rng.randrange(e)
                periods.append((a,rng.randrange(a,e)))
            sections,_ = frontier(periods,e)
            verify_frontier(periods,e,sections)
            costs = [sum(minimum_cache(periods,[b]*e)) for b in range(len(periods)+2)]
            require(all(words_for_budget(sections,b)==v for b,v in enumerate(costs)),
                    "certificate missed intermediate integer budget")
            require(all(budget_for_words(sections,s)==next(b for b,v in enumerate(costs) if v<=s)
                        for s in range(len(periods)+2)), "incorrect inverse reconstruction budget")
            checked += len(costs)
    print(checked,"integer budgets and storage inverses")


def run(case):
    name = NAMES[case]
    plan = NativePlan(LARGE if case=="go" else OLD/name/"dated")
    pins,_,periods = native_lifetimes(plan)
    start = process_time()
    sections,solves = frontier(periods,plan.epochs)
    built = process_time()
    checks = verify_frontier(periods,plan.epochs,sections)
    verified = process_time()
    profile = json.loads((AREA/case/"frontier.json").read_bytes())
    for b in (0,16,64,256,1024):
        require(words_for_budget(sections,b)==profile["profiles"][str(b)]["digest_words"],"different independent primal")
    sizes = sorted({len(periods)*i//20 for i in range(21)})
    limits = [budget_for_words(sections,s) for s in sizes]
    require(all(max(missing_counts(periods,minimum_cache(periods,[b]*plan.epochs),plan.epochs),default=0)<=b
                for b in set(limits)), "inverse frontier violated an actual old checkpoint")
    result = dict(epochs=plan.epochs, root_calendar=plan.identity.hex(), mandatory_public_words=len(pins),
                  distinct_candidate_digests=len(periods), integer_budgets=sections[-1].last+1, segments=len(sections),
                  dual_solves=solves, independent_primal_checks=checks, solve_cpu=built-start, verify_cpu=verified-built,
                  inverse=list(zip(sizes,limits,strict=True)), witnesses=[asdict(s) for s in sections])
    (AREA/case/"all-budgets.json").write_text(json.dumps(result,indent=2)+"\n")
    print(case,result["integer_budgets"],len(sections),solves,round(built-start,3),round(verified-built,3),flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=["exhaustive",*NAMES])
    case=cli.parse_args().case
    if case=="exhaustive":
        exhaustive()
    else:
        run(case)
