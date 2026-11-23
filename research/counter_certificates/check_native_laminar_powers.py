"""Compare the same power-coded packet via streamed, native direct and NTT evaluation."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from time import perf_counter

from check_laminar_window_repair import example
from ct_cold_disclosure import TreeHash
from laminar_power_repair import Powers, PrimePowers, _Residues, _distinct_powers
from laminar_window_repair import Demand
from native_laminar_powers import OUTPUT, P, build, encode
from source_public_sample import load


def small():
    for p in (2, 3, 5, 7, 17, 71):
        field = _Residues(p)
        for base in range(1, p):
            for n in range(p + 2):
                assert _distinct_powers(field, base, n) == (len({pow(base, j, p) for j in range(n)}) == n)
    plan = Powers(16, example())
    code = PrimePowers(plan, P, 2, certificate='integer')
    source = list(range(16))
    assert encode(code, source)[0] == encode(code, source, direct=True)[0] == code.encode(iter(source))
    large = Powers(193, [Demand(0, 193, 2)])
    try:
        PrimePowers(large, P, 2, certificate='vandermonde')
    except ValueError:
        pass
    else:
        raise AssertionError('base 2 repeats after 192 coordinates in Goldilocks')
    PrimePowers(large, P, 7, certificate='vandermonde')
    blank = PrimePowers(Powers(0, []), P, 2, certificate='integer')
    assert encode(blank, []) == (b'', 0)
    return {'tiny_equal': True, 'order_of_two': 192}


def signed(case, trials):
    ct = case == 'sabre'
    path = Path('tmp/checkpoint-boundaries-2026-11-19') / ('sabre8192.json' if ct else 'go49152.json')
    verifier = (Path(__file__).with_name('ct_public_prefix.py').resolve() if ct else
                Path('tmp/monotone-graph-2026-11-21/go-note/check'))
    body = path.read_bytes()
    sample = load(body, verifier, 'sabre' if ct else None)
    assert sample.base == 0
    source = [int.from_bytes(TreeHash.leaf(row)[:7], 'little') for row in sample.rows]
    n = len(source)
    result = dict(prefix=n, signed_size=sample.signed_size, root=sample.tree.at(n).root.hex(),
                  corpus=sha256(body).hexdigest(), receivers={})
    # The two children cover the root, so three equally noisy readers reduce to
    # two independently protected blocks. This is the ordinary MDS control.
    for d in (4, 128, 384):
        demands = [Demand(0, n, d), Demand(0, n//2, d), Demand(n//2, n, d)]
        codec = PrimePowers(Powers(n, demands), P, 7, certificate='vandermonde')
        times = {True: [], False: []}
        reference = None
        for trial in range(trials):
            for direct in ([True, False] if trial % 2 == 0 else [False, True]):
                start = perf_counter()
                packet, fast_groups = encode(codec, source, direct=direct)
                times[direct].append(perf_counter() - start)
                if reference is None:
                    reference = packet
                assert packet == reference
                if not direct:
                    ntt = fast_groups
        # Decode one genuine hole at each child, with all other original symbols retained.
        for demand in demands:
            expected = tuple(source[demand.lo:demand.hi])
            cache = list(expected)
            cache[len(cache)//2] = None
            assert codec.decode(demand, cache, reference) == expected
        result['receivers'][d] = dict(total_words=codec.plan.total, sha256=sha256(reference).hexdigest(),
                                      ntt_groups=ntt, direct_median=median(times[True]),
                                      adaptive_median=median(times[False]))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=['small', 'go', 'sabre'])
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--rounds', type=int, default=3)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    if args.build:
        build()
    data = small() if args.case == 'small' else signed(args.case, args.rounds)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / f'native-{args.case}.json').write_text(json.dumps(data, indent=2) + '\n')
    print(json.dumps(data, sort_keys=True), flush=True)
