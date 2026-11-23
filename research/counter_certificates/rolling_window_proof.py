"""Joint ordered-range proofs using a genuine global SCclaim1 source and optional boundary transitions."""

from bisect import bisect_left, bisect_right
from struct import pack

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from rolling_window_plan import plan
from shared_window_service import merged
from single_successor_index import G0, global_step, ke
from vindex_history import uint


TAG = b'SCruns01'
LOW = (-1, 0)
HIGH = (1 << 256, 0)


def mandatory(keys, queries):
    n = len(keys)
    if not n:
        return []
    spans = []
    for key, windows in queries.items():
        for lo, hi, latest in windows:
            if lo == hi:
                continue
            lower, upper = (key, lo), (key, hi - 1)
            if latest:
                candidate = bisect_right(keys, upper) - 1
                if candidate >= 0 and lower <= keys[candidate]:
                    lower = keys[candidate]
            a = max(0, bisect_right(keys, lower) - 1)
            b = min(n - 1, bisect_left(keys, upper))
            spans.append((a, b + 1))
    return spans


def forest(n, runs, points, opaque):
    """One word for each maximal unneeded subtree with any point unavailable locally."""
    if not runs:
        return None
    stops = [b - 1 for _, b in runs]
    known = merged((max(0, a - 1), b) for a, b in runs)
    starts = [a for a, _ in known]

    def fold(a, width, first, last):
        if first == last:
            j = bisect_right(starts, a) - 1
            if j < 0 or known[j][1] < a + width:
                return opaque(a, width)
        if width == 1:
            return points[a]
        cut = split_size(width)
        mid = bisect_left(stops, a + cut, first, last)
        return TreeHash.join(fold(a, cut, first, mid), fold(a + cut, width - cut, mid, last))

    return fold(0, n, 0, len(stops))


def locate(n, size, runs, pairs, queries):
    """Establish both order boundaries for each full window or the suffix determining latest."""
    starts, ends = [], []
    offset = 0
    for a, b in runs:
        starts.append(pairs[offset] if a else LOW)
        offset += b - a
        ends.append(pairs[offset-1] if b != n else HIGH)
    answers = {}
    for key, windows in queries.items():
        require(type(key) is int and 0 <= key < 1 << 256, 'invalid source route')
        for lo, hi, latest in windows:
            require(uint(lo) and uint(hi) and lo <= hi <= size and type(latest) is bool, 'invalid original window')
            positions = ()
            if n and lo < hi:
                lower, upper = (key, lo), (key, hi - 1)
                a, b = bisect_left(pairs, lower), bisect_right(pairs, upper)
                if latest and a < b:
                    a = b - 1
                    lower = pairs[a]
                j = bisect_right(starts, lower) - 1
                require(j >= 0 and upper <= ends[j], 'window crosses an unauthenticated rank gap')
                positions = tuple(p for _, p in pairs[a:b])
            answers[key, lo, hi, latest] = positions
    return answers


def build(index, queries, raw, *, widen=True):
    n = len(index.rows)
    selected = plan(n, mandatory(index.keys, queries), widen=widen)
    data, siblings = bytearray(), bytearray()
    pairs, points = [], {}
    for a, b in selected.runs:
        data.extend(pack('>QQ', a, b - a))
        if a:
            points[a-1] = index.global_chains[a]
            data.extend(points[a-1])
        for rank in range(a, b):
            key, p, h = index.rows[rank]
            pairs.append((key, p))
            data.extend(ke(key) + pack('>Q', p) + h)
            points[rank] = index.global_chains[rank+1]
    snapshot = index.global_tree.at(n)

    def opaque(a, width):
        h = snapshot.subroot(a, width)
        siblings.extend(h)
        return h

    root = forest(n, selected.runs, points, opaque)
    assert root is None or root == index.global_tree.root()
    answers = locate(n, len(raw), selected.runs, pairs, queries)
    returned = sorted({p for ps in answers.values() for p in ps})
    assert len(data) + len(siblings) == selected.cost
    return [TAG, bytes(data), bytes(siblings), [raw[p] for p in returned]]


def read(n, root, queries, packet, size):
    require(type(packet) is list and len(packet) == 4 and packet[0] == TAG, 'invalid rolling-range response')
    _, encoded, path, bodies = packet
    require(type(bodies) is list and uint(n) and uint(size), 'invalid rolling source size or raw table')
    reader = Reader(encoded)
    runs, pairs, points, hashes = [], [], {}, {}
    while reader.at < len(encoded):
        a, count = reader.number(8), reader.number(8)
        b = a + count
        require(count > 0 and b <= n and (not runs or runs[-1][1] < a), 'overlapping or invalid rolling runs')
        runs.append((a, b))
        state = reader.take(32) if a else G0
        if a:
            points[a-1] = state
        for rank in range(a, b):
            key, p, h = reader.number(32), reader.number(8), reader.take(32)
            require(p < size and (not pairs or pairs[-1] < (key, p)) and hashes.setdefault(p, h) == h,
                    'inconsistent original coordinates or leaf')
            pairs.append((key, p))
            state = global_step(state, key, p, h)
            points[rank] = state
    reader.done()
    proof = Reader(path)
    actual = forest(n, runs, points, lambda a, width: proof.take(32))
    proof.done()
    require((n or root == TreeHash.empty) and (actual is None or root == actual), 'different rolling source root')
    positions = locate(n, size, runs, pairs, queries)
    ordered = sorted({p for ps in positions.values() for p in ps})
    require(len(bodies) == len(ordered), 'wrong number of original bodies')
    raw = dict(zip(ordered, bodies, strict=True))
    require(all(type(v) is bytes and TreeHash.leaf(v) == hashes[p] for p, v in raw.items()), 'different original body')
    answers = {q: tuple((p, raw[p]) for p in ps) for q, ps in positions.items()}
    return answers, dict(runs=len(runs), rows=len(pairs), siblings=len(path)//32, raw_bodies=len(raw))
