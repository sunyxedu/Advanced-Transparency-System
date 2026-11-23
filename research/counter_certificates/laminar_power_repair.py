"""One public field element defines every coefficient of a laminar broadcast matrix."""

from dataclasses import dataclass
from fractions import Fraction
from math import comb

from laminar_window_repair import Codec, Plan, RankDefect, _field_word, _prime


@dataclass(frozen=True)
class Support:
    lo: int
    hi: int
    weight: int


class Powers:
    def __init__(self, size, demands):
        # Regenerate the matching-feasible template directly from the agreed receiver contract.
        self.plan = Plan(size, demands)
        self.rows = []
        first = dict.fromkeys(self.plan.roots, 0)
        required = dict(self.plan.radii)
        self.requirements = {}
        for span in self.plan.order:
            lo, hi = span
            end = first[span] + self.plan.installed[span]
            self.rows.extend(Support(lo, hi, w) for w in range(first[span], end))
            children = self.plan.children[span]
            for child in children:
                first[child] = end
            radius = required[span]
            if not radius:
                continue
            if self.plan.installed[span]:
                self.requirements[span] = radius
            else:
                # Every check lies in a single child. Demands for this window factor
                # into the corresponding per-child ranks, including the clipped radius.
                if hi - lo != sum(b - a for a, b in children):
                    raise ValueError('no check covers an exposed positive-radius coordinate')
                for child in children:
                    required[child] = max(required[child], min(radius, child[1] - child[0]))
        self.rows = tuple(self.rows)

    def local(self, span):
        return tuple(row for row in self.rows if span[0] <= row.lo and row.hi <= span[1])

    def degree_bounds(self):
        """Maximum normalized minor degree and summed bound on exceptional nonzero bases."""
        maximum = total = 0
        for span, d in self.requirements.items():
            weights = sorted(r.weight for r in self.local(span))
            width = span[1] - span[0]
            # Across all permutations of k selected rows/columns, the worst difference
            # pairs high and low weights with the furthest remaining column positions.
            bound = _spread(width, d, weights)
            maximum = max(maximum, bound)
            total += comb(width, d) * bound
        return maximum, total

    def failure_bound(self, field_size):
        """Union bound when t is drawn uniformly from the nonzero field elements."""
        if field_size < 2:
            raise ValueError('invalid field size')
        return min(Fraction(1), Fraction(self.degree_bounds()[1], field_size - 1))

    def integer_bound(self, cap):
        """Upper bound on normalized absolute determinants at 2, saturated at cap."""
        if type(cap) is not int or cap < 1:
            raise ValueError('invalid determinant cap')
        maximum = 1
        for span, d in self.requirements.items():
            weights = sorted(r.weight for r in self.local(span))
            width = span[1] - span[0]
            distinct = sorted(set(weights))
            cases = []
            if len(distinct) >= d:
                cases.append((_spread(width, d, distinct), 1))
            if len(distinct) < len(weights) and d >= 2:
                # Equal-weight rows have disjoint supports. Fixing the unordered
                # columns assigned to that weight permits at most one ordering.
                cases.append((_spread(width, d, weights), 2))
            for spread, divisor in cases:
                if spread == 0:
                    continue
                if spread >= cap.bit_length():
                    return cap
                terms = 1
                for factor in range(2, d + 1):
                    terms *= factor
                    if terms >= cap * divisor:
                        return cap
                # The maximum-weight permutation, like the minimum, is unique.
                bound = (1 + terms // divisor) << (spread - 1)
                maximum = max(maximum, bound)
                if maximum >= cap:
                    return cap
        return maximum


def _spread(width, count, weights):
    return sum((weights[-i - 1] - weights[i]) * (width - 1 - 2*i) for i in range(count//2))


def greedy_minor(rows, positions):
    """Return the unique minimum-weight feasible assignment, or None."""
    if len(rows) != len(positions) or len(set(positions)) != len(positions):
        raise ValueError('expected a square minor with distinct columns')
    available = sorted(positions)
    answer = [None] * len(rows)
    for i in sorted(range(len(rows)), key=lambda j: -rows[j].weight):
        row = rows[i]
        chosen = next((j for j, x in enumerate(available) if row.lo <= x < row.hi), None)
        if chosen is None:
            return None
        answer[i] = available.pop(chosen)
    return tuple(answer)
