"""Finite list-counting checks for communication with a bounded leaf-query budget."""

from collections import Counter
from hashlib import sha256
from itertools import product
from math import comb, log2
import json


def bits_of_entropy(p):
    return 0 if p == 0 or p == 1 else -p*log2(p)-(1-p)*log2(1-p)


def candidates(k, alphabet, budget, root, advice):
    state = sha256(bytes((root, advice))).digest()
    lists = [set() for _ in range(k)]
    for _ in range(budget):
        i, guess = state[0] % k, state[1] % alphabet
        lists[i].add(guess)
        state = sha256(state+bytes((i, guess))).digest()
    return lists


def check(k, bits, q, trusted_bits, proof_bits):
    alphabet = 1 << bits
    choices = [[candidates(k, alphabet, q, d, c) for c in range(1 << proof_bits)]
               for d in range(1 << trusted_bits)]
    data = tuple(product(range(alphabet), repeat=k))
    histogram = Counter()
    for payloads in data:
        root = sha256(bytes(payloads)).digest()[0] % (1 << trusted_bits)
        # Give the sender its best message for this whole input and public digest.
        histogram[max(sum(x in guesses for x, guesses in zip(payloads, lists))
                      for lists in choices[root])] += 1
    strict = 0
    for r in range(1, k+1):
        hit = sum(frequency for g, frequency in histogram.items() if g >= r)
        bound = (1 << (trusted_bits+proof_bits))*comb(q, r)*alphabet**(k-r)
        assert hit <= bound
        strict += bound < len(data)
    mean = sum(g*count for g, count in histogram.items())/len(data)
    if mean:
        lower = mean*(bits-log2(q/mean))-k*bits_of_entropy(mean/k)
        assert lower <= trusted_bits+proof_bits+1e-12
    return len(data), strict


def exact_enumeration_cost():
    cases = 0
    for k in range(1, 9):
        for bits in range(1, 9):
            for missing in range(bits+1):
                q = k*(1 << missing)
                c = k*(bits-missing)
                # k fixed high parts give lists of 2**missing payloads each.
                # This meets the list-guessing bound, prior to proof authentication.
                assert (1 << c)*(q//k)**k == (1 << bits)**k
                cases += 1
    return cases


if __name__ == '__main__':
    runs = [check(k, b, q, d, c) for k, b in ((3, 2), (4, 3)) for q in (4, 6, 10)
            for d, c in ((0, 0), (1, 1), (2, 2))]
    print(json.dumps(dict(payload_vectors=sum(n for n, _ in runs),
                          nonvacuous_tail_bounds=sum(u for _, u in runs),
                          exact_list_tradeoffs=exact_enumeration_cost()), sort_keys=True))
