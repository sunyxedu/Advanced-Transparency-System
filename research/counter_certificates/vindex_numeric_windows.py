"""Ordered point paths on the unmodified VIndex trie and a two-date native page scheduler."""

from dataclasses import dataclass

from term_interval_portfolio import Period, optimum
from vindex_external_audit import Cursor, bit, split, valid_name


def _leaf_name(db, record):
    offset = record[3]
    size = int.from_bytes(db._take('keys', offset, 2), 'big')
    return db._take('keys', offset + 2, size)


def numeric_endpoint(db, epoch, query):
    """Return a real leaf using the old bit path and at most one extreme-leaf descent."""
    if not valid_name(query):
        raise ValueError('invalid canonical VIndex key')
    root, _ = db.root(epoch)
    if not root:
        return None
    c = Cursor(db.tape, root)
    forks = []
    while c.v[2]:
        _, _, code, left, right, _ = c.v
        b = code - 1
        direction = bit(query, b)
        forks.append((b, direction, left, right))
        c.at(right if direction else left)
    native = _leaf_name(db, c.v)
    if query == native:
        return native
    mismatch = split(query, native)
    high = query > native
    for b, direction, left, right in forks:
        if mismatch < b and high != direction:
            # The query lies outside the whole common prefix. All remaining
            # comparisons take the same side of the chosen child's separators.
            c.at(right if high else left)
            while c.v[2]:
                c.at(c.v[4] if high else c.v[3])
            return _leaf_name(db, c.v)
    return native


@dataclass(frozen=True, order=True)
class Window:
    key: str
    lo: int
    hi: int


def elementary(windows, cuts):
    if len(cuts) != 2 or not 0 < cuts[0] < cuts[1]:
        raise ValueError('expected two increasing dated index sizes')
    events = {}
    for w in windows:
        if not 0 <= w.lo <= w.hi <= cuts[1] or not valid_name(w.key.encode('ascii')):
            raise ValueError('invalid bounded full window')
        if w.lo < w.hi:
            delta = events.setdefault(w.key, {})
            delta[w.lo] = delta.get(w.lo, 0) + 1
            delta[w.hi] = delta.get(w.hi, 0) - 1
    bands = []
    for key, delta in sorted(events.items()):
        delta.setdefault(cuts[0], 0)
        active, start = 0, 0
        for end, add in sorted(delta.items()):
            if active and start < end:
                bands.append(Window(key, start, end))
            active += add
            start = end
    return tuple(bands)


def page_plan(bands, cuts, traces):
    """traces[date][key] = (keys-body bytes, [(values-body bytes, first index), ...]).

    Keys bodies are complete stock responses and are charged per target and date.
    Values bodies are cached by (canonical key, byte content), including across dates.
    Endpoints, raw source pins and HTTP request/transport overhead are external charges.
    """
    if tuple(sorted(bands)) != tuple(bands):
        raise ValueError('bands must be sorted by canonical key and lower bound')
    terms = [{}, {}]
    incidence = []
    for t, band in enumerate(bands):
        needs = []
        for side, cut in enumerate(cuts):
            needed = set()
            if band.hi <= cut:
                packet, pages = traces[side][band.key]
                needed.add(('keys', side, band.key, packet))
                for body, first in pages:
                    needed.add(('values', band.key, body))
                    if first <= band.lo:
                        break
            needs.append(needed)
            for key in needed:
                old = terms[side].get(key)
                if old is not None and old.last != t - 1:
                    raise ValueError('native page has nonconsecutive demand')
                terms[side][key] = Period(old.first if old else t, t, len(key[-1]))
        incidence.append(needs)
    # A common immutable page with disjoint support is impossible here: both
    # demand sets are prefixes of that key's eligible elementary bands. The
    # oldest view's cutoff clips the suffix of that set.
    infinity = 1 + sum(p.weight for row in terms for p in row.values())
    fees = [(0 if w.hi <= cuts[0] else infinity, 0) for w in bands]
    result = optimum(len(bands), *terms, fees=fees)
    if any(w.hi > cuts[s] for w, s in zip(bands, result.choices, strict=True)):
        raise ValueError('invalid selected view')
    return result, incidence


def union_bytes(incidence, choices):
    paid = set()
    for costs, side in zip(incidence, choices, strict=True):
        paid.update(costs[side])
    return sum(len(k[-1]) for k in paid)


def _paid_prefix(row, lower):
    if lower is None:
        return 0, []
    keys_response, chain = row
    count = 0
    for _, first in chain:
        count += 1
        if first <= lower:
            break
    return len(keys_response), chain[:count]


def _two_prefix_bytes(left, right):
    total = sum(len(body) for chain in (left, right) for body, _ in chain)
    i = j = 0
    while i < len(left) and j < len(right):
        l_body, l_first = left[i]
        r_body, r_first = right[j]
        if l_first == r_first:
            if l_body == r_body:
                total -= len(l_body)
            i += 1
            j += 1
        elif l_first > r_first:
            i += 1
        else:
            j += 1
    return total


def two_frontiers(bands, cuts, traces):
    """Exact named-response price in linear page and band visits, given verified chains."""
    choices, cost = [], 0
    start = 0
    while start < len(bands):
        key = bands[start].key
        end = start + 1
        while end < len(bands) and bands[end].key == key:
            end += 1
        mid = start
        while mid < end and bands[mid].hi <= cuts[0]:
            mid += 1
        if any(w.lo < cuts[0] for w in bands[mid:end]):
            raise ValueError('source cutoff must be an elementary boundary')
        right_fee, all_late = _paid_prefix(traces[1][key], bands[start].lo)
        late_price = right_fee + sum(len(b) for b, _ in all_late)
        left_fee, early = _paid_prefix(traces[0][key], bands[start].lo if mid > start else None)
        later_fee, tail = _paid_prefix(traces[1][key], bands[mid].lo if mid < end else None)
        mixed_price = left_fee + later_fee + _two_prefix_bytes(early, tail)
        if mixed_price < late_price:
            choices.extend([0] * (mid - start) + [1] * (end - mid))
            cost += mixed_price
        else:
            choices.extend([1] * (end - start))
            cost += late_price
        start = end
    return cost, choices
