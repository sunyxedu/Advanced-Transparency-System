"""Check the exact candidate-position tradeoff and realize every rank permutation on a page."""

from collections import Counter
from hashlib import sha256
from itertools import combinations, permutations, product
from math import factorial

from copying_position_table import Table, verify_point


def page_positions(order):
    size = len(order)
    arity = 1 << (size-1).bit_length()
    initial = tuple((i,sha256(b"old"+bytes([i])).digest()) for i in range(size))
    table = Table(arity,initial)
    for slot in order:
        table.write(slot,sha256(b"new"+bytes([slot])).digest())
    assert table.header.old_slots == (1 << size)-1 and table.header.active.size == 0
    for slot in order:
        value, opening = table.get(slot,proof=True)
        assert value == sha256(b"new"+bytes([slot])).digest()
        verify_point(arity,table.header,slot,value,opening)
    return tuple(table.header.tip(arity,slot) for slot in range(size))


def check():
    pages = matrices = partitions = 0
    for size in (2,3,4,6):
        orders = tuple(permutations(range(size)))
        for order in orders:
            assert page_positions(order) == tuple(2*order.index(slot) for slot in range(size))
            pages += 1
        for budget in range(1,size+1):
            if size <= 4:
                row_choices = tuple(frozenset(r) for r in combinations(range(size),budget))
                for candidates in product(row_choices,repeat=size):
                    matches = sum(all(order[i] in row for i,row in enumerate(candidates))
                                  for order in orders)
                    assert matches**budget <= factorial(budget)**size
                    matrices += 1
            if size % budget == 0:
                buckets = Counter(tuple(i//budget for i in ranks) for ranks in orders)
                per_header = factorial(budget)**(size//budget)
                assert set(buckets.values()) == {per_header}
                assert len(buckets) == factorial(size)//per_header
                partitions += 1
    return dict(realized_page_permutations=pages,admissible_matrices=matrices,
                exact_block_partitions=partitions)


if __name__ == "__main__":
    print(check())
