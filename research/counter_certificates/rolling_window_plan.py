"""Minimum byte tariff for disclosing consecutive rolling transitions under an RFC point root."""

from dataclasses import dataclass
from functools import lru_cache

from rank_page_cover import split_size
from shared_window_service import merged


@dataclass(slots=True, frozen=True)
class Choice:
    cost: int
    selected: int
    middle: int = 0
    children_rooted: bool = False


@dataclass(slots=True)
class Node:
    width: int
    states: dict
    left: object = None
    right: object = None


def leaf(allowed):
    states = {}
    for current in allowed:
        for following in (0, 1):
            cost = 72 * current + 48 * (not current and following)
            if not current or following:
                states[current, following, False] = Choice(cost, current)
            states[current, following, True] = Choice(cost + 32 * (not current and not following), current)
    return Node(1, states)


def combine(left, right):
    states = {}

    def offer(key, cost, count, middle, mode):
        old = states.get(key)
        if old is None or (cost, count) < (old.cost, old.selected):
            states[key] = Choice(cost, count, middle, mode)

    for (first, middle, mode), a in left.states.items():
        for final in (0, 1):
            b = right.states.get((middle, final, mode))
            if b is None:
                continue
            cost, count = a.cost + b.cost, a.selected + b.selected
            offer((first, final, mode), cost, count, middle, mode)
            if not mode:
                # Forward only this opaque node. Its descendants still pay their row and seed costs.
                offer((first, final, True), cost + 32, count, middle, False)
    return Node(left.width + right.width, states, left, right)


@dataclass(slots=True, frozen=True)
class Plan:
    cost: int
    runs: tuple
    tables: int


def plan(n, required, *, widen=True):
    """Costs cover run headers, seeds, triples and native siblings; an empty answer needs no root opening."""
    if type(n) is not int or n < 0:
        raise ValueError("invalid point count")
    spans = list(required)
    if any(type(a) is not int or type(b) is not int or not 0 <= a <= b <= n for a, b in spans):
        raise ValueError("invalid required range")
    spans = merged(sorted(spans))
    if not spans:
        return Plan(0, (), 0)

    @lru_cache(None)
    def uniform(width, forced):
        if width == 1:
            return leaf((1,) if forced else ((0, 1) if widen else (0,)))
        cut = split_size(width)
        return combine(uniform(cut, forced), uniform(width - cut, forced))

    cursor = 0
    mixed = 0

    def visit(a, width):
        nonlocal cursor, mixed
        while cursor < len(spans) and spans[cursor][1] <= a:
            cursor += 1
        if cursor == len(spans) or spans[cursor][0] >= a + width:
            return uniform(width, False)
        start, end = spans[cursor]
        if start <= a and a + width <= end:
            return uniform(width, True)
        mixed += 1
        cut = split_size(width)
        return combine(visit(a, cut), visit(a + cut, width - cut))

    root = visit(0, n)
    cost, _, first = min((choice.cost + 16 * bit, choice.selected, bit)
                         for (bit, after, mode), choice in root.states.items() if not after and mode)
    runs = []

    def recover(node, a, first, following, rooted):
        choice = node.states[first, following, rooted]
        if not choice.selected:
            return
        if choice.selected == node.width:
            if runs and runs[-1][1] == a:
                runs[-1] = runs[-1][0], a + node.width
            else:
                runs.append((a, a + node.width))
            return
        recover(node.left, a, first, choice.middle, choice.children_rooted)
        recover(node.right, a + node.left.width, choice.middle, following, choice.children_rooted)

    recover(root, 0, first, 0, True)
    return Plan(cost, tuple(runs), mixed + uniform.cache_info().currsize)
