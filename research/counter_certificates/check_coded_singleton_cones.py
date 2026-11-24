"""Check version packing and replay a coded, cross-date singleton oracle transcript."""

from collections import defaultdict
from itertools import chain, combinations, product

from check_native_archive_orbit import digest, replay, verify_frontier
from coded_singleton_cones import best_bound, cone, cone_bound, pruned_bound, requests


class History:
    def __init__(self, height):
        self.height = height
        self.at, self.values, self.children = {}, {}, {}
        for t, snapshot in replay(height, 1).items():
            state = {p: (*p, birth) for p, (_, birth) in snapshot.items()}
            self.at[t] = state
            for (j, i), key in state.items():
                self.values[key] = snapshot[j, i][0]
                if j:
                    children = state[j-1, 2*i], state[j-1, 2*i+1]
                    assert self.children.setdefault(key, children) == children
        self.public = {k: v for k, v in self.values.items() if k[0] in (0, height)}
        self.inputs = {self.values[left] + self.values[right]: parent
                       for parent, (left, right) in self.children.items()}
        assert len(self.inputs) == len(self.children)

    def pad_input(self, key):
        # One real hash from a different date using public primitives only.
        j, i, birth = key
        other = self.at[(birth + 1) % len(self.at)]
        position = (j + i) % (1 << (self.height - 1))
        return self.public[other[0, 2*position]] + self.public[other[0, 2*position+1]]


def pack(height, updates, depth, snapshots, disjoint_paths=False):
    hidden = set()
    queries = list(requests(height, updates, depth, disjoint_paths=disjoint_paths))
    for t, slot, sides in queries:
        snapshot = snapshots[t]
        proof = verify_frontier(height, [slot], snapshot)
        for root in sides:
            assert proof[root] == snapshot[root][0]
            for j, i, birth in cone(height, t, root, depth):
                assert snapshot[j, i][1] == birth and birth >= 0
                assert (j, i, birth) not in hidden
                hidden.add((j, i, birth))
    plan = cone_bound(height, updates, 0, depth, disjoint_paths=disjoint_paths)
    assert len(queries) == plan.queries
    assert len(hidden) == plan.roots * ((1 << depth) - 1)
    if disjoint_paths:
        for t, slot, _ in queries:
            for j in range(1, height):
                i = slot >> j
                assert (j, i, snapshots[t][j, i][1]) not in hidden
    return queries, hidden


def xor_word(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def answer(history, t, slot, read_advice, oracle):
    # Each cold process sees the original leaves and root, its charged advice,
    # a public version calendar, and the responses to its own oracle calls.
    state = history.at[t]

    def side(j, i, expand):
        key = state[j, i]
        if j == 0:
            return history.public[key]
        if expand:
            left = side(j-1, 2*i, expand-1)
            right = side(j-1, 2*i+1, expand-1)
            return oracle(left + right)
        return xor_word(read_advice(key), oracle(history.pad_input(key)))

    # Include a nonprogrammed oracle trial and reorder side reconstruction.
    if t % 2:
        oracle(b'extra trial' + t.to_bytes(4, 'big'))
    sides = {j: side(j, (slot >> j) ^ 1, (j+t) % 3) for j in reversed(range(history.height))}
    node = history.public[state[0, slot]]
    for j in range(history.height):
        other = sides[j]
        node = oracle(other + node if (slot >> j) & 1 else node + other)
    assert node == history.public[state[history.height, 0]]


def background(data):
    return digest(b'independent background' + data)


def extract(history, queries, hidden):
    known = {k: v for k, v in history.values.items() if k not in hidden}
    advice, events, fills = {}, {}, []
    trials = 0

    def read_advice(key):
        return advice.setdefault(key, xor_word(history.values[key], digest(b'J' + history.pad_input(key))))

    def oracle(data):
        nonlocal trials
        trials += 1
        key = history.inputs.get(data)
        if key is None:
            return background(data)
        left, right = history.children[key]
        if left not in known or right not in known:
            events[trials] = key
            known[left], known[right] = data[:32], data[32:]
        if key not in known:
            fills.append(history.values[key])
            known[key] = history.values[key]
        return known[key]

    for t, slot, _ in queries:
        answer(history, t, slot, read_advice, oracle)
    fills.extend(history.values[key] for key in sorted(hidden - known.keys()))
    return advice, events, fills, trials


def reconstruct(history, queries, hidden, advice, events, fills):
    # Neither the true predicate for an untyped native hit nor unknown numerical
    # preimages is available. A hit on known operands can be recognized locally.
    known = {k: v for k, v in history.values.items() if k not in hidden}
    parents = defaultdict(list)
    ready = {}
    for parent, (left, right) in history.children.items():
        parents[left].append(parent)
        parents[right].append(parent)
        if left in known and right in known:
            ready[known[left]+known[right]] = parent
    words, trials = iter(fills), 0

    def learn(key, value):
        if key in known:
            assert known[key] == value
            return
        known[key] = value
        for parent in parents[key]:
            left, right = history.children[parent]
            if left in known and right in known:
                ready[known[left]+known[right]] = parent

    def oracle(data):
        nonlocal trials
        trials += 1
        if trials in events:
            key = events[trials]
            assert data not in ready
            left, right = history.children[key]
            learn(left, data[:32])
            learn(right, data[32:])
        key = ready.get(data)
        if key is None:
            return background(data)
        if key not in known:
            learn(key, next(words))
        return known[key]

    for t, slot, _ in queries:
        answer(history, t, slot, advice.__getitem__, oracle)
    for key in sorted(hidden - known.keys()):
        learn(key, next(words))
    assert next(words, None) is None and known == history.values
    return trials


def check():
    dates = nodes = cases = traces = trials = events_count = recovered = 0
    for h in range(2, 9):
        size = 1 << h
        snapshots = replay(h, 1)
        for depth, disjoint in product(range(1, h), (False, True)):
            queries, hidden = pack(h, 2*size, depth, snapshots, disjoint)
            cases += 1
            dates += len(queries)
            nodes += len(hidden)
            if h not in (4, 6, 8) or depth not in (1, 2, 3, 4):
                continue
            history = History(h)
            # Across-query order may differ from issue order and birth order.
            ordered = list(chain(reversed(queries[::2]), queries[1::2]))
            advice, events, fills, work = extract(history, ordered, hidden)
            assert reconstruct(history, ordered, hidden, advice, events, fills) == work
            saved = len(hidden) - len(fills)
            roots = sum(len(sides) for _, _, sides in ordered)
            charged_work = work - len(queries)*h if disjoint else work
            assert saved >= roots - charged_work // ((1 << depth) - 1)
            assert len(events) <= saved
            traces += 1
            trials += work
            events_count += len(events)
            recovered += saved
    # At T>h the simultaneous direct-disclosure lower for a singleton vanishes.
    finite = best_bound(64, 1 << 18, 80)
    assert (finite.depth, finite.stride, finite.words) == (3, 5, 501821)
    for costs in product(range(4), repeat=4):
        for budget in range(sum(costs)+1):
            affordable = max(len(group) for n in range(5) for group in combinations(costs, n)
                             if sum(group) <= budget)
            assert pruned_bound(costs, budget) == len(costs) - affordable
    print(dict(packing_cases=cases, authenticated_samples=dates, disjoint_versions=nodes,
               restored_traces=traces, oracle_calls=trials, annotated_hits=events_count,
               first_used_words=recovered, h64_T80=finite))


if __name__ == '__main__':
    check()
