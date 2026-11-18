"""Compare private page boundary lookup to complete sorted arrays."""

from bisect import bisect_left, bisect_right
import json
from random import Random

from packed_digit_runs import Layout, Packed
from rank_page_bounds import PageBounds


def check():
    rng, queries, directories = Random(1187), 0, 0
    for bits in (2,4,7):
        p, radix = Layout(bits, 4), 1 << bits
        for n in (1,7,47,301):
            for values in (sorted(rng.randrange(radix) for _ in range(n)), [radix//2]*n,
                           [0]*(n//2)+[radix-1]*(n-n//2)):
                data = Packed.from_values(p, values)
                for size in (1,4,11,28):
                    for collisions in (False, True):
                        directory = PageBounds(data, size, rng, collisions)
                        directories += directory.directory is not None
                        for digit in range(radix):
                            assert directory.interval(digit) == (bisect_left(values,digit),bisect_right(values,digit))
                            queries += 1
    return dict(queries=queries, populated_directories=directories, forced_collisions=True, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
