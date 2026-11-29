"""Price every selectable original posting digest, including windows and old native map leaves."""

from array import array
from dataclasses import dataclass

from latest_native_window_sweep import Fenwick
from native_point_cache_gain import Jobs
from packed_digit_runs import require
from rank_page_cover import split_size
from raw_rfc_lifetimes import perfect_address, suffix_address


class PostingPlan:
    """Genuine key-scoped aligned words and right-spine words at all distinct issued counts."""

    def __init__(self, dates, posts, *, key_order=None):
        self.dates = tuple(dates)
        self.n = dates[-1] if dates else 0
        require(all(a < b for a, b in zip((0, *self.dates), self.dates)), "unordered raw publication sizes")
        # A name whose sequence is empty has no native slot. With the source's
        # order provided, the compiler does not need a comparison sort of names.
        active = {k for k, seq in posts.items() if len(seq)}
        if key_order is None:
            self.keys = tuple(sorted(active))
        else:
            order = tuple(key_order)
            named = set(order)
            require(len(named) == len(order) and active <= named <= posts.keys(), "different source and posting names")
            self.keys = tuple(k for k in order if k in active)
        self.positions = [posts[k] for k in self.keys]
        self.children = []
        self.key_indices, self.starts, self.widths = (array('Q') for _ in range(3))
        self.bases, self.suffix_bases, self.counts = [], [], []
        date_at = array('Q')
        first = 0
        for e, n in enumerate(self.dates):
            date_at.extend(array('Q', [e]) * (n - first))
            first = n

        def add(k, start, width, children):
            address = len(self.children)
            self.key_indices.append(k)
            self.starts.append(start)
            self.widths.append(width)
            self.children.append(children)
            return address

        for k, seq in enumerate(self.positions):
            self.bases.append(len(self.children))
            self.suffix_bases.append({})
            counts = []
            previous = -1
            stack = []
            for i, p in enumerate(seq):
                require(type(p) is int and previous < p < self.n, "nonincreasing original posting positions")
                if i and date_at[previous] != date_at[p]:
                    counts.append(i)
                start, width = i, 1
                node = add(k, start, width, ())
                while stack and self.widths[stack[-1]] == width:
                    left = stack.pop()
                    start -= width
                    width *= 2
                    node = add(k, start, width, (left, node))
                stack.append(node)
                previous = p
            if seq:
                counts.append(len(seq))
            self.counts.append(counts)
            for count in counts:
                if not (count & (count - 1)):
                    continue
                self.suffix_bases[k][count] = len(self.children)
                start = count - (count & -count)
                tail = self.bases[k] + perfect_address(count, (count - start).bit_length() - 1)
                while start:
                    width = start & -start
                    left = self.bases[k] + perfect_address(start, width.bit_length() - 1)
                    start -= width
                    tail = add(k, start, count - start, (left, tail))

    def node(self, key_index, start, width):
        """Look up a logical posting interval by zero-based key index and posting rank."""
        require(0 <= key_index < len(self.keys) and width > 0 and 0 <= start <= len(self.positions[key_index]) - width,
                "unknown original posting extent")
        end = start + width
        if width & (width - 1):
            return self.suffix_bases[key_index][end] + suffix_address(end, start, width)
        return self.bases[key_index] + perfect_address(end, width.bit_length() - 1)

    def label(self, node):
        """The physical Common slot is one plus the zero-based index in the agreed key order."""
        return self.key_indices[node] + 1, self.starts[node], self.widths[node]

    def original_grain(self, grain):
        require(grain > 0 and not grain & (grain - 1), "invalid stock posting grain")
        return {i for i, width in enumerate(self.widths) if width >= grain and not width & (width - 1)}


def _name_masses(plan, direct, key_weights):
    if key_weights is None:
        return direct
    weights = [key_weights[k] for k in plan.keys]
    require(all(v >= 0 for v in weights), "negative original name probability")
    return [value * weights[k] for value, k in zip(direct, plan.key_indices, strict=True)]


def target_posting_rates(plan, profiles, *, key_weights=None):
    """Integrate top-level posting-root and hidden-guard reads over arbitrary profile order.

    The five fields of a profile are (issue, lower, exclusive upper, latest,
    rate per registered name). Each top-level read is rebuilt independently;
    an original reader memoizes top-level calls but not recursive operands.
    """
    n = plan.n
    issued = [None] * (n + 1)
    endpoint_events = [None] * (n + 1)

    def append_at(buckets, index, entry):
        if buckets[index] is None:
            buckets[index] = []
        buckets[index].append(entry)

    for e, lo, hi, latest, rate in profiles:
        require(0 <= e < len(plan.dates) and 0 <= lo <= hi <= plan.dates[e]
                and type(latest) is bool and rate >= 0, "invalid original posting workload")
        if rate:
            append_at(issued, plan.dates[e], (hi if latest else lo, hi, rate))

    direct = [0] * len(plan.children)
    for parent, children in enumerate(plan.children):
        if not children:
            continue
        seq = plan.positions[plan.key_indices[parent]]
        width = plan.widths[parent]
        end = plan.starts[parent] + width
        birth = seq[end - 1]
        death = seq[end] if end < len(seq) and width & (width - 1) else n
        append_at(endpoint_events, birth, -(parent + 1))
        append_at(endpoint_events, death, parent + 1)

    at_left, at_right = Fenwick(n + 1), Fenwick(n + 1)
    cumulative = [0] * (n + 1)
    total = 0
    for cutoff in range(n + 1):
        for lower, upper, rate in issued[cutoff] or ():
            at_left.add(lower, rate)
            at_right.add(upper, rate)
            total += rate
        cumulative[cutoff] = total
        for signed in endpoint_events[cutoff] or ():
            parent = abs(signed) - 1
            seq = plan.positions[plan.key_indices[parent]]
            first, width = plan.starts[parent], plan.widths[parent]
            end = first + width
            middle = first + split_size(width)
            lchild, rchild = plan.children[parent]
            # The predecessor/successor guard hides precisely one child on a
            # visited boundary edge. Its inducing endpoint lies in (p_i,p_j].
            left_at = at_left.interval(seq[middle] + 1, (seq[end] if end < len(seq) else n) + 1)
            right_at = at_right.interval(seq[first - 1] + 1 if first else 0, seq[middle - 1] + 1)
            if signed > 0:
                direct[lchild] += left_at
                direct[rchild] += right_at
            else:
                direct[lchild] -= left_at
                direct[rchild] -= right_at

    for k, (seq, counts) in enumerate(zip(plan.positions, plan.counts, strict=True)):
        # Lookup always reads a positive requested key's entire value root,
        # even if the caller requests an empty temporal interval.
        for count in counts:
            death = seq[count] if count < len(seq) else n
            direct[plan.node(k, 0, count)] += cumulative[death] - cumulative[seq[count - 1]]

    return _name_masses(plan, direct, key_weights)


class _MonotoneRanks:
    """Index range of endpoints in (lo, hi] along an ascending or descending schedule."""

    def __init__(self, coordinates, n):
        self.size = len(coordinates)
        self.ascending = all(a <= b for a, b in zip(coordinates, coordinates[1:]))
        require(self.ascending or all(a >= b for a, b in zip(coordinates, coordinates[1:])),
                "posting profile axis is not monotone")
        self.prefix = array('Q', [0]) * (n + 2)
        for x in coordinates:
            self.prefix[x + 1] += 1
        for i in range(1, n + 2):
            self.prefix[i] += self.prefix[i - 1]

    def interval(self, lo, hi):
        a, b = self.prefix[lo + 1], self.prefix[hi + 1]
        return (a, b) if self.ascending else (self.size - b, self.size - a)


def target_posting_monotone(plan, families, *, key_weights=None):
    """Use linear work per schedule monotone separately in cutoff, lower-or-upper, and upper."""
    n = plan.n
    direct = [0] * len(plan.children)
    for profiles in families:
        cutoffs, lefts, rights, masses = [], [], [], [0]
        for e, lo, hi, latest, rate in profiles:
            require(0 <= e < len(plan.dates) and 0 <= lo <= hi <= plan.dates[e]
                    and type(latest) is bool and rate >= 0, "invalid original posting workload")
            if rate:
                cutoffs.append(plan.dates[e])
                lefts.append(hi if latest else lo)
                rights.append(hi)
                masses.append(masses[-1] + rate)
        if not cutoffs:
            continue
        held = _MonotoneRanks(cutoffs, n)
        lower = _MonotoneRanks(lefts, n)
        upper = lower if rights == lefts else _MonotoneRanks(rights, n)

        def shared(first, past, endpoint):
            a, b = max(first, endpoint[0]), min(past, endpoint[1])
            return masses[b] - masses[a] if a < b else 0

        for parent, pair in enumerate(plan.children):
            if not pair:
                continue
            seq = plan.positions[plan.key_indices[parent]]
            first, width = plan.starts[parent], plan.widths[parent]
            end = first + width
            middle = first + split_size(width)
            after = seq[end] if end < len(seq) else n
            a, b = held.interval(seq[end - 1], after if width & (width - 1) else n)
            left, right = pair
            direct[left] += shared(a, b, lower.interval(seq[middle], after))
            direct[right] += shared(a, b, upper.interval(seq[first - 1] if first else -1, seq[middle - 1]))
        for k, (seq, counts) in enumerate(zip(plan.positions, plan.counts, strict=True)):
            for count in counts:
                a, b = held.interval(seq[count - 1], seq[count] if count < len(seq) else n)
                direct[plan.node(k, 0, count)] += masses[b] - masses[a]
    return _name_masses(plan, direct, key_weights)


def native_map_post_roots(posting, mplan, physical_ids):
    """Return a local posting root per genuine old leaf in native graph order, or None for a branch."""
    words = (mplan.source / 'keys').read_bytes()
    keys = []
    for at in mplan.key_offsets:
        size = int.from_bytes(words[at:at + 2], 'big')
        keys.append(words[at + 2:at + 2 + size])
    require(tuple(keys) == posting.keys, "physical Common slot order differs from native source records")
    branches = len(mplan.branch_starts)
    return [None if i < mplan.branch_rows else
            posting.node(mplan.site_of[i] - branches, 0, mplan.counts[i - mplan.branch_rows]) for i in physical_ids]


def registered_map_rates(children, issued_roots, map_leaf_post, posting, profiles, *, key_weights=None):
    """Price the stock hidden map lookups for one present target. Roots exclude genesis."""
    require(len(issued_roots) == len(posting.dates) and len(children) == len(map_leaf_post),
            "wrong dated native map for the original posting records")
    per_name = [0] * len(children)
    for e, lo, hi, latest, rate in profiles:
        require(0 <= e < len(issued_roots) and 0 <= lo <= hi <= posting.dates[e]
                and type(latest) is bool and rate >= 0, "invalid dated native map request")
        if issued_roots[e] >= 0:
            per_name[issued_roots[e]] += rate

    sizes = []
    for pair, node in zip(children, map_leaf_post, strict=True):
        if pair:
            sizes.append(sum(sizes[c] for c in pair))
        else:
            k = posting.key_indices[node]
            weight = 1 if key_weights is None else key_weights[posting.keys[k]]
            require(weight >= 0, "negative registered name mass")
            sizes.append(weight)
    base = [0] * len(children)
    for parent in reversed(range(len(children))):
        for child in children[parent]:
            base[child] += per_name[parent] * (sizes[parent] - sizes[child])
            per_name[child] += per_name[parent]
    return base


@dataclass(frozen=True)
class Layout:
    post_offset: int
    dummy: int
    map_offset: int


def selectable_jobs(raw_children, raw_base, posting, post_base, map_children, map_base, map_leaf_post,
                    *, denominator=1, nroots=1):
    """Attach actual posting subtrees to old map leaves. Mark layout.dummy prepaid in the optimizer."""
    require(len(raw_children) == len(raw_base) and len(posting.children) == len(post_base)
            and len(map_children) == len(map_base) == len(map_leaf_post), "unaligned native rates")
    post_offset = len(raw_children)
    dummy = post_offset + len(post_base)
    map_offset = dummy + 1
    children = list(raw_children)
    children.extend(tuple(post_offset + c for c in pair) for pair in posting.children)
    children.append(())
    for pair, word in zip(map_children, map_leaf_post, strict=True):
        if pair:
            require(word is None, "a native map branch cannot bind a direct posting root")
            children.append(tuple(map_offset + c for c in pair))
        else:
            require(word is not None and 0 <= word < len(post_base), "missing original map leaf's posting root")
            children.append((post_offset + word, dummy))
    weights = [1] * len(children)
    weights[dummy] = 0
    result = Jobs(children, [], weights=weights, scale_points=True)
    result.base = [*raw_base, *post_base, 0, *map_base]
    result.denominator, result.nroots = denominator, nroots
    return result, Layout(post_offset, dummy, map_offset)
