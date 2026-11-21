"""Compare every quotient against materialized integers, including different cohort bases."""

import argparse
import json
from math import prod
from pathlib import Path
from random import Random

from check_static_rsa_vector import read
from time_path_products import TimePathProducts


def check(group):
    rng = Random(4503)
    leaves = bridges = 0
    for cuts in (1, 2, 3, 8, 13, 19):
        tree = TimePathProducts(group, cuts)
        factors = [rng.choice((1, 1, 5, 11, 19, (1 << 129) + 51)) for _ in range(2 * tree.width)]
        challenges = [rng.choice((1, 1, 5, 10, 19, 19, 25)) for _ in range(cuts)]
        moduli = tree.challenge_tree(challenges)
        roots = tree.roots(factors)
        whole = tree.quotients(factors, moduli)
        paths = []
        for t, m in enumerate(challenges):
            node = tree.width + t
            path = []
            while node:
                path.append(node)
                node //= 2
            paths.append(path)
            value = prod(factors[i] for i in path)
            assert roots[t] == group.normalize(pow(group.base, value, group.modulus))
            if m == 1:
                assert whole[t] is None
            else:
                assert whole[t] == (group.normalize(pow(group.base, value // m, group.modulus)), value % m)
            leaves += 1
        for depth in range(tree.width.bit_length()):
            cohort = [v if i.bit_length() == depth + 1 else 1 for i, v in enumerate(factors)]
            other = [v if i.bit_length() != depth + 1 else 1 for i, v in enumerate(factors)]
            cohort_q = tree.quotients(cohort, moduli)
            other_q = tree.quotients(other, moduli)
            for t, m in enumerate(challenges):
                if m == 1:
                    continue
                d = prod(cohort[i] for i in paths[t])
                k = prod(other[i] for i in paths[t])
                j, dr = cohort_q[t]
                _, r = other_q[t]
                full, residue = whole[t]
                assert dr == d % m and r == k % m and residue == dr * r % m
                den = pow(j, r, group.modulus) * pow(group.base, dr*r//m, group.modulus)
                actual = group.normalize(full * pow(den, -1, group.modulus))
                assert actual == group.normalize(pow(group.base, d * (k // m), group.modulus))
                bridges += 1
    return dict(path_leaves=leaves, variable_base_quotients=bridges, setup=group.identity.hex())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(read(args.parameters))))
