"""Price explicit correct-hit traces on independently pinned native component covers."""

import argparse
import json

from check_native_component_cover import CASES, OUT
from native_component_cover import components_of, incidence, options, verify
from native_component_routes import Components
from vindex_dated_plan import NativePlan


def select(rows, certificate, registered_hash_inputs, budget, word_bits):
    """Choose a subset whose unconditional literal covering lower is certified."""
    packed = set(certificate['packing'])
    dual = dict(certificate['dual'])
    denom = certificate['denominator']
    hint = budget * registered_hash_inputs.bit_length()
    selected, total_lower = [], 0
    for ds, _ in components_of(rows, incidence(rows)):
        local = sorted(packed.intersection(ds))
        optimum = max(((0, 0, []), (len(local)*(word_bits-hint), len(local), local)))
        by_weight = sorted((d for d in ds if dual.get(d,0)), key=lambda d: (-dual[d], d))
        mass = in_pack = 0
        for n,d in enumerate(by_weight,1):
            mass += dual[d]
            in_pack += d in packed
            lower = max(in_pack, (mass+denom-1)//denom)
            credit = word_bits*lower-hint*n
            if credit > optimum[0]:
                optimum = credit, lower, by_weight[:n]
        _, lower, take = optimum
        total_lower += lower
        selected.extend(take)
    return dict(demands=sorted(selected), certified_cover_lower=total_lower,
                registered_branch_inputs=registered_hash_inputs, word_bits=word_bits,
                hint_bits_per_request=hint, extra_advice_bits=total_lower*word_bits-hint*len(selected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='+', choices=tuple(CASES))
    parser.add_argument('--budgets', type=int, nargs='+', default=(1,4))
    args = parser.parse_args()
    for case in args.cases:
        plan = NativePlan(CASES[case])
        graph = Components(plan.pairs, (i-1 for i in plan.root_ids))
        for budget in args.budgets:
            proof = json.loads((OUT/f'{case}-{budget}.json').read_text())
            if proof['history'] != plan.identity.hex() or proof['budget'] != budget:
                raise ValueError('certificate does not cover the current native issuer')
            verify(graph, budget, proof)
            rows = options(graph,budget)
            result = select(rows,proof,plan.branch_rows,budget,256)
            # Restrict the true incidence relation to these actual demand IDs
            # and independently re-evaluate both lower witnesses componentwise.
            selected = {d:rows[d] for d in result['demands']}
            packed = set(proof['packing'])
            dual = dict(proof['dual'])
            den = proof['denominator']
            actual = sum(max(len(packed.intersection(ds)),(sum(dual.get(d,0) for d in ds)+den-1)//den)
                         for ds,_ in components_of(selected,incidence(selected)))
            if actual < result['certified_cover_lower']:
                raise ValueError('selected old requests fail their claimed anchor lower')
            result.update(history=plan.identity.hex(), budget=budget)
            (OUT/f'{case}-{budget}-trials.json').write_text(json.dumps(result,separators=(',',':'))+'\n')
            print(case,budget,len(selected),result['certified_cover_lower'],result['extra_advice_bits'],
                  round(result['extra_advice_bits']/(256*proof['upper']),4),flush=True)


if __name__ == '__main__':
    main()
