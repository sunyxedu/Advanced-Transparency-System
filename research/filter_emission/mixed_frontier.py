"""Exact checks for fixed-tree proofs, hybrid anchors and filter refinements.

This is a finite combinatorial diagnostic. It implements no cryptographic
hash, signature, log verifier, probability experiment or performance test.
"""

from collections import Counter
from functools import lru_cache
from itertools import combinations, product
import json

from .calendar import EmissionCalendar


def leaves(tree) -> frozenset[int]:
    if isinstance(tree, int):
        return frozenset((tree,))
    return leaves(tree[0]) | leaves(tree[1])


def balanced(values: tuple[int, ...]):
    assert values
    if len(values) == 1:
        return values[0]
    split = len(values) // 2
    return balanced(values[:split]), balanced(values[split:])


def comb(values: tuple[int, ...], right: bool):
    if len(values) == 1:
        return values[0]
    if right:
        return values[0], comb(values[1:], right)
    return comb(values[:-1], right), values[-1]


@lru_cache(None)
def shapes(size: int) -> tuple:
    if size == 1:
        return (None,)
    return tuple((left, right) for split in range(1, size)
                 for left in shapes(split) for right in shapes(size - split))


def numbered(shape):
    cursor = 0

    def visit(node):
        nonlocal cursor
        if node is None:
            value = cursor
            cursor += 1
            return value
        return visit(node[0]), visit(node[1])

    return visit(shape)


def proof_code(tree, selected: frozenset[int]) -> tuple[str, int]:
    if not selected <= leaves(tree):
        raise ValueError("selected leaf is outside the fixed tree")

    def visit(node):
        if leaves(node).isdisjoint(selected):
            return "00", 0
        if isinstance(node, int):
            return "01", 0
        left, left_count = visit(node[0])
        right, right_count = visit(node[1])
        return "1" + left + right, 1 + left_count + right_count

    return visit(tree)


def decode_code(tree, code: str) -> frozenset[int]:
    """Decode against the fixed topology; malformed streams fail explicitly."""
    cursor = 0

    def visit(node):
        nonlocal cursor
        if cursor >= len(code):
            raise ValueError("truncated proof code")
        symbol = code[cursor]
        cursor += 1
        if symbol == "1":
            if isinstance(node, int):
                raise ValueError("branch at an original leaf")
            return visit(node[0]) | visit(node[1])
        if symbol != "0" or cursor >= len(code):
            raise ValueError("invalid terminal token")
        terminal = code[cursor]
        cursor += 1
        if terminal == "0":
            return frozenset()
        if terminal != "1" or not isinstance(node, int):
            raise ValueError("selected terminal is not an original leaf")
        return frozenset((node,))

    result = visit(tree)
    if cursor != len(code):
        raise ValueError("trailing proof code")
    return result


def ancestor_sets(tree) -> dict[int, frozenset[tuple[int, ...]]]:
    result = {}

    def visit(node, path, parents):
        if isinstance(node, int):
            assert node not in result
            result[node] = frozenset(parents)
            return
        visit(node[0], path + (0,), parents + (path,))
        visit(node[1], path + (1,), parents + (path,))

    visit(tree, (), ())
    return result


def union_cost(ancestors, selected) -> int:
    return len(set().union(*(ancestors[item] for item in selected)))


def subsets(values):
    values = tuple(values)
    for size in range(len(values) + 1):
        for chosen in combinations(values, size):
            yield frozenset(chosen)


def pareto(pairs) -> tuple[tuple[int, int], ...]:
    result = []
    best_work = None
    for count, work in sorted(set(pairs)):
        if best_work is None or work < best_work:
            result.append((count, work))
            best_work = work
    return tuple(result)


def hybrid_frontier(tree, selected: frozenset[int], block_size: int):
    """Optimal (certificate messages, global branches); local paths excluded."""
    if type(block_size) is not int or block_size < 1 or block_size & (block_size - 1):
        raise ValueError("block size must be a positive power of two")
    if not selected <= leaves(tree):
        raise ValueError("selected leaf is outside the fixed tree")
    blocks = {item // block_size for item in selected}
    pairs = []
    for certified in subsets(blocks):
        global_leaves = frozenset(item for item in selected
                                  if item // block_size not in certified)
        pairs.append((len(certified), proof_code(tree, global_leaves)[1]))
    return pareto(pairs)


def check_tree_codes() -> dict:
    tree_count = cases = extensions = 0
    for size in range(1, 8):
        for shape in shapes(size):
            tree = numbered(shape)
            ancestors = ancestor_sets(tree)
            seen = set()
            histogram = Counter()
            for selected in subsets(range(size)):
                code, work = proof_code(tree, selected)
                assert len(code) == 3 * work + 2
                assert code not in seen
                seen.add(code)
                assert decode_code(tree, code) == selected
                assert union_cost(ancestors, selected) == work
                histogram[work] += 1
                for item in set(range(size)) - selected:
                    assert union_cost(ancestors, selected | {item}) >= work
                    extensions += 1
                cases += 1
            for cap in range(size):
                assert sum(v for u, v in histogram.items() if u <= cap) < 8 ** (cap + 1)
            tree_count += 1
    malformed = [((0, 1), ""), ((0, 1), "0"), ((0, 1), "01"),
                 ((0, 1), "000"), ((0, 1), "x"), (0, "10000")]
    for tree, code in malformed:
        try:
            decode_code(tree, code)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed code accepted")
    return dict(ordered_trees=tree_count, leaf_sets=cases,
                extra_leaf_monotonicity=extensions, rejected_codes=len(malformed))


def check_hybrid_choices() -> dict:
    cases = leaf_assignments = 0
    values = tuple(range(8))
    trees = [balanced(values), comb(values, False), comb(values, True),
             balanced((0, 4, 2, 6, 1, 5, 3, 7))]
    for tree in trees:
        ancestors = ancestor_sets(tree)
        for block_size in (1, 2, 4, 8):
            for selected in subsets(values):
                pairs = []
                for certified_leaves in subsets(selected):
                    count = len({item // block_size for item in certified_leaves})
                    work = union_cost(ancestors, selected - certified_leaves)
                    pairs.append((count, work))
                    leaf_assignments += 1
                expected = pareto(pairs)
                actual = hybrid_frontier(tree, selected, block_size)
                assert actual == expected
                for target_weight in (1, 2, 5, 16):
                    assert min(d * target_weight + u for d, u in actual) == min(
                        d * target_weight + u for d, u in pairs)
                cases += 1
    return dict(tree_block_query_cases=cases, leaf_anchor_assignments=leaf_assignments)


def check_uniform_addresses() -> dict:
    evaluations = cases = 0
    for width in range(3, 13):
        modulus = 1 << width
        for output in range(1, width):
            counts = Counter(((seed * 3) % modulus) >> (width - output)
                             for seed in range(1, modulus, 2))
            assert len(counts) == 1 << output
            assert set(counts.values()) == {1 << (width - 1 - output)}
            evaluations += modulus // 2
            cases += 1
    zero = {((seed * 0) % 256) >> 4 for seed in range(1, 256, 2)}
    assert zero == {0}
    return dict(width_output_pairs=cases, odd_multiplier_evaluations=evaluations,
                zero_query_nonuniform=True)


@lru_cache(None)
def partitions(start: int, span: int):
    result = [((start, span),)]
    if span > 1:
        half = span // 2
        result.extend(left + right for left in partitions(start, half)
                      for right in partitions(start + half, half))
    return tuple(result)


def check_partitions() -> dict:
    cases = 0
    for span in (1, 2, 4, 8, 16):
        for terminal in partitions(0, span):
            count = len(terminal)
            assert sum(size for _, size in terminal) == span
            largest = max(terminal, key=lambda item: item[1])
            assert largest[1] * count >= span
            candidates = []
            size = span
            while size * count >= span:
                candidates.extend((a, size) for a in range(0, span, size))
                if size == 1:
                    break
                size //= 2
            assert largest in candidates and len(candidates) < 2 * count
            cases += 1
    return dict(complete_partitions=cases, maximum_span=16)


def check_descendant_windows() -> dict:
    cut, beta, block_size = 4096, 16, 16
    roots = [(cut - 16 * span, span) for span in (16, 32, 64, 128)]
    calendar = EmissionCalendar(cut.bit_length() - 1, beta)
    objects = []
    for _ in range(cut):
        objects.extend(calendar.step())
    used = set()
    counts = []
    for start, span in roots:
        descendants = [item for item in objects
                       if start <= item.start and item.start + item.span <= start + span]
        assert descendants
        blocks = {item.ordinal // block_size for item in descendants}
        assert not blocks & used
        used |= blocks
        assert all(start <= item.row_cut <= start + 4 * span for item in descendants)
        assert all((item.ordinal // block_size + 2) * block_size <= calendar.objects
                   for item in descendants)
        interval_labels = {(item.start, item.span) for item in descendants
                           if item.kind == "descriptor"}
        assert len(interval_labels) == 2 * span - 1
        counts.append(dict(span=span, descendant_objects=len(descendants),
                           intervals=len(interval_labels), certificate_blocks=len(blocks)))
    return dict(row_cut=cut, object_cut=calendar.objects, beta=beta,
                block_size=block_size, roots=counts)


def check_independent_supports() -> dict:
    """Finite exact product counts; no sampled seed tuples or asymptotic trial."""
    supports = [tuple(range(0, 4)), tuple(range(4, 12)), tuple(range(12, 28))]
    values = tuple(range(32))
    configurations = tuples = 0
    for tree in (balanced(values), comb(values, True), comb(values, False)):
        ancestors = ancestor_sets(tree)
        for chosen_supports in combinations(supports, 2):
            histogram = Counter(union_cost(ancestors, chosen)
                                for chosen in product(*chosen_supports))
            total = len(chosen_supports[0]) * len(chosen_supports[1])
            assert sum(histogram.values()) == total
            for cap in range(32):
                assert sum(count for work, count in histogram.items() if work <= cap) < 8 ** (cap + 1)
            configurations += 1
            tuples += total
    return dict(tree_support_configurations=configurations, uniform_leaf_tuples=tuples)


def check_seed_dependent_layout() -> dict:
    """A changed leaf placement can gather selected leaves directly at the top."""
    selected = frozenset((3, 267, 544, 1001))
    values = tuple(range(1024))
    changed = (balanced(tuple(sorted(selected))),
               balanced(tuple(item for item in values if item not in selected)))
    work = union_cost(ancestor_sets(changed), selected)
    assert work == len(selected)
    fixed_work = union_cost(ancestor_sets(balanced(values)), selected)
    assert fixed_work > work
    return dict(leaves=len(values), selected=len(selected), fixed_layout_branches=fixed_work,
                changed_layout_branches=work,
                scope="Changed placement depends on selected addresses; no online archive bound supplied.")


def check_integer_budgets() -> list[dict]:
    result = []
    for height in (33, 65, 129, 257, 513, 1025):
        assert height & 1  # A complete raw boundary in the many-key source.
        log_height = (height - 1).bit_length()
        log_beta = height.bit_length()
        log_terminals = 2 * log_height
        # Illustrative polynomial B; no actual signing budget/security is inferred.
        log_block = 3 * log_height
        first = max((height + 1) // 2, log_block, log_terminals + log_beta)
        roots = height - 4 - first
        if roots < 2:
            result.append(dict(height=height, useful=False, reason="too few selected roots"))
            continue
        group = roots // 2
        eta = first + 4 - log_beta - 2 * log_terminals
        cap = group * eta // 6 - 1
        if eta <= 0 or cap < 0:
            result.append(dict(height=height, useful=False, reason="nonpositive entropy budget"))
            continue
        exponent = roots + 3 * (cap + 1) - group * eta
        assert 2 * exponent <= 2 * roots - group * eta
        assert 2 * ((1 << first) * 3) > (1 << log_block)
        result.append(dict(height=height, log2_beta=log_beta, log2_block=log_block,
                           log2_terminal_cap=log_terminals, first_level=first,
                           selected_roots=roots, required_certificates=group,
                           hash_branch_cap=cap, entropy_budget=eta,
                           failure_log2_upper=exponent, useful=exponent < 0))
    assert any(item.get("useful") for item in result)
    return result


def main() -> None:
    print(json.dumps(dict(tree_codes=check_tree_codes(), hybrid_choices=check_hybrid_choices(),
                          uniform_addresses=check_uniform_addresses(),
                          partitions=check_partitions(), windows=check_descendant_windows(),
                          independent_supports=check_independent_supports(),
                          seed_dependent_layout=check_seed_dependent_layout(),
                          integer_budgets=check_integer_budgets(), performance_experiment=False),
                     indent=2))


if __name__ == "__main__":
    main()
