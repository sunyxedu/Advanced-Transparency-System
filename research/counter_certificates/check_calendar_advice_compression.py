"""Replay the multiscale encoded-advice deadline argument on complete historical RFC proofs."""

from collections import Counter, deque
from dataclasses import dataclass
from fractions import Fraction

from ct_cold_disclosure import visit
from packed_digit_runs import require
from rfc_advice_compression import Graph, first_appointments, replay_appointments, xor


@dataclass(frozen=True)
class Probe:
    held: int
    width: int
    targets: tuple
    places: tuple
    cut: tuple


def calendar(g, seed):
    # The middle shell [s,2s) belongs to every held head in [2s,4s).
    # Input order and date order both differ from increasing normalized-cost width.
    series = ((83, 8, 0, 2), (171, 4, 0, 3), (289, 16, 0, 2),
              (214, 4, 3, 2), (351, 16, 2, 2))
    planned = {}
    intervals = []
    for held, width, first, count in series:
        shell = 1 << (held.bit_length() - 2)
        targets, places = [], []
        for pair in range(first, first + count):
            left = shell + 2 * width * pair
            start = left + (pair % 2) * width
            require(left + 2 * width <= 2 * shell, 'target pair outside its middle shell')
            targets.append(g.id[start, width])
            places.append((start ^ width) + (3 * pair + seed) % width)
            intervals.append((start, start + width))
        planned[held] = targets, places
    spans = sorted(intervals)
    require(all(b <= c for (_, b), (c, _) in zip(spans, spans[1:])), 'target blocks overlap')

    # These extra ordinary positions expose the same siblings in fresh proofs:
    # a small original target after its deadline and a wider future target before its deadline.
    planned[214][1].extend((planned[171][1][0], planned[171][1][2], planned[289][1][1]))
    probes = []
    for held, width, _, _ in sorted(series, key=lambda row: row[1]):
        targets, points = planned[held]
        points = tuple(sorted(set(points)))
        cut = tuple(g.frontier(points, held))
        require(set(targets) <= set(cut), 'a designated opposite subtree is not a genuine answer field')
        probes.append(Probe(held, width, tuple(targets), points, cut))
    return probes


class CodedServer:
    def __init__(self, g, probes):
        self.g, self.probes = g, probes
        targets = [v for p in probes for v in p.targets]
        all_targets = set(targets)
        self.direct = set(targets[::3])
        encoded = {v for p in probes for v in p.cut if v not in all_targets}
        encoded.update(self.direct)
        for v in targets[1::3]:
            encoded.update(g.children[v])
        # A constant public schedule orders these native addresses. Only the XORs carry labels.
        self.anchor = g.prefix[0]
        self.code = []
        previous = self.anchor
        for v in sorted(encoded - g.free, key=lambda node: (g.spans[node][1], g.spans[node][0])):
            self.code.append((v, xor(g.labels[previous], g.labels[v])))
            previous = v

    def serve(self, public, oracle, output, begin=lambda i: None):
        wires = []
        field = 0
        for i, p in enumerate(self.probes):
            begin(i)
            previous = public[self.anchor]
            available = {}
            for v, encoded in self.code:
                previous = xor(previous, encoded)
                available[v] = previous
            memo = {}
            def value(v):
                if v in public:
                    return public[v]
                if v in available and (v not in self.direct or v in p.targets):
                    return available[v]
                if v not in memo:
                    a, b = self.g.children[v]
                    memo[v] = oracle(b'\1' + value(a) + value(b))
                return memo[v]

            oracle(b'ordinary background probe ' + previous + bytes([i]))
            proof = tuple(value(v) for v in p.cut)
            returned = dict(zip(p.cut, proof, strict=True))
            for v in p.targets:
                output(field, returned[v])
                field += 1
            wires.append(proof)
        return wires


def internal_vertices(g, root):
    queue = deque([root])
    while queue:
        v = queue.popleft()
        if g.children[v]:
            yield v
            queue.extend(g.children[v])


def verify_proof(g, probe, proof, public):
    fields = iter(zip(probe.cut, proof, strict=True))
    def outside(a, w):
        v, word = next(fields)
        require(v == g.id[a, w] and word == g.labels[v], 'wrong native word or frontier order')
        return word

    def join(a, b):
        message = b'\1' + a + b
        require(message in g.inputs, 'proof verification reached an unprogrammed native input')
        return g.labels[g.inputs[message]]

    root = visit(probe.held, [(p, p + 1) for p in probe.places], outside,
                 lambda p: public[g.id[p, 1]], join)
    require(next(fields, None) is None and root == public[g.prefix[probe.held - 1]],
            'public frontier verification failed at its actual held head')


def check(seed):
    g = Graph(351, seed)
    probes = calendar(g, seed)
    widths = [p.width for p in probes]
    require(widths == sorted(widths) and [p.held for p in probes] != sorted(p.held for p in probes),
            'the calendar failed to reorder nonmonotone date and width sequences')
    public = {v: g.labels[v] for v in g.free}
    server = CodedServer(g, probes)
    code_addresses = [v for v, _ in server.code]
    shells = {1 << (p.held.bit_length() - 2) for p in probes}
    def containing_shell(v):
        a, w = g.spans[v]
        return next((s for s in shells if s <= a and a + w <= 2 * s), None)
    coded_shells = list(map(containing_shell, code_addresses))
    cross_pairs = sum(a is not None and b is not None and a != b for a, b in zip(coded_shells, coded_shells[1:]))
    require(cross_pairs, 'missing XOR advice across two disjoint historical middle shells')
    events, messages, call_probes = [], [], []
    first, seen_in = {}, {}
    targets = [v for p in probes for v in p.targets]
    current = None
    def begin(i):
        nonlocal current
        current = i

    def original(message):
        v = g.inputs.get(message)
        call = len(call_probes)
        call_probes.append(current)
        messages.append(message)
        events.append(('query', call, v))
        if v is None:
            return g.background(message)
        first.setdefault(v, call)
        seen_in.setdefault(v, set()).add(current)
        return g.labels[v]

    def output(field, word):
        v = targets[field]
        require(word == g.labels[v], 'an encoder appointment refers to an incorrect output')
        events.append(('output', field, v))

    wires = server.serve(public, original, output, begin)
    for probe, proof in zip(probes, wires, strict=True):
        verify_proof(g, probe, proof, public)

    hidden, charged, full = {}, set(), 0
    charged_mass = Fraction()
    cross_width_calls = 0
    for deadline, p in enumerate(probes):
        for root in p.targets:
            nodes = tuple(internal_vertices(g, root))
            require(len(nodes) == p.width - 1 and not (set(nodes) & g.free), 'free or nonperfect target')
            omitted = next((v for v in nodes if v not in first or call_probes[first[v]] > deadline), None)
            if omitted is not None:
                hidden[omitted] = deadline
                continue
            full += 1
            for v in nodes:
                call = first[v]
                w = probes[call_probes[call]].width
                require(call not in charged and w <= p.width, 'first native call double billed or overcharged')
                charged.add(call)
                charged_mass += Fraction(1, w - 1)
                cross_width_calls += w < p.width
    total_mass = sum((Fraction(1, widths[i] - 1) for i in call_probes), Fraction())
    require(full <= charged_mass <= total_mass and full + len(hidden) == len(targets),
            'the exact deadline misses or factor-normalized call charges differ')
    appointments = first_appointments(g, hidden, events)
    owner = {v: i for i, p in enumerate(probes) for v in p.targets}
    for v, (role, index, _) in appointments.items():
        when = call_probes[index] if role == 'query' else owner[targets[index]]
        require(when <= hidden[v], 'hidden native value first recovered after its block reply')
    later = [v for v, deadline in hidden.items() if v in first and call_probes[first[v]] > deadline]
    kinds = Counter(event for event, _, _ in appointments.values())
    repeated = sum(len(epochs) > 1 for epochs in seen_in.values())
    require(any(appointments[v][0] == 'output' and v in probes[call_probes[first[v]]].cut for v in later)
            and kinds['query'] and kinds['output'] and cross_width_calls and repeated,
            'calendar did not exercise delayed programmed responses, both appointments or cold reuse')

    def run_decoded(oracle, emit):
        requested = iter(messages)
        def checked(message):
            require(message == next(requested), 'decoder issued a different oracle address')
            answer = oracle(message)
            v = g.inputs.get(message)
            expected = g.background(message) if v is None else g.labels[v]
            require(answer == expected, 'simulated answer differs from the original classical oracle')
            return answer
        result = server.serve(public, checked, emit)
        require(next(requested, None) is None, 'decoder omitted an original oracle query')
        return result

    recovered, known, calls = replay_appointments(g, appointments, run_decoded)
    require(known == g.labels and recovered == wires and calls == len(call_probes), 'coded calendar replay diverged')
    return dict(proofs=len(wires), calls=calls, marked=len(hidden), full=full, later=len(later),
                operand=kinds['query'], output=kinds['output'], charged=len(charged), cross_width=cross_width_calls,
                repeated=repeated, cross_pairs=cross_pairs)


if __name__ == '__main__':
    totals = Counter()
    for seed in range(9):
        totals.update(check(seed))
    print('9 coded calendars,', ', '.join(f'{n} {key}' for key, n in totals.items()))
