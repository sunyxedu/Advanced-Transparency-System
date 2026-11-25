"""One shared native skew-list membership proof for all snapshots in a ready cover."""

from bisect import bisect_left

from check_skew_page_authentication import NIL, digest, uints
from delayed_run_schedule import promotion
from entropy_ready_catalog import Announcement, covered
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import query_packet, verify_query
from packed_digit_runs import require


def plan(t):
    spans = covered(t)
    ticks = [s.start+s.width+s.width//2 for s in spans]
    ranks = sorted({t-i for i in ticks})
    return spans, ticks, ranks


def sizes(n):
    result = []
    remaining = n
    while remaining:
        width = (1 << ((remaining+1).bit_length()-1))-1
        remaining -= width
        result.append(width)
    result.reverse()
    return result


def reconstruct(t, ranks, entries, operand, archive=None):
    """Reconstruct the same old SHA tree. Opaque operands arrive in depth-first order."""
    def subtree(start, size, a, b, stored):
        if a == b:
            return operand(stored.hashed if stored else None)
        selected = ranks[a] == start
        value = digest(b'entry', entries[start].encode()) if selected else operand(stored.body[:32] if stored else None)
        if size == 1:
            require(selected and a+1 == b, 'inconsistent single announcement')
            return digest(b'leaf', value)
        child = (size-1)//2
        split = bisect_left(ranks, start+child+1, a+int(selected), b)
        left = subtree(start+1, child, a+int(selected), split, stored.left if stored else None)
        right = subtree(start+1+child, child, split, b, stored.right if stored else None)
        return digest(b'node', value+left+right)

    heads = []
    start = pos = 0
    cell = archive.heads[t] if archive else None
    for size in sizes(t):
        if pos == len(ranks):
            break
        stop = bisect_left(ranks, start+size, pos)
        node = subtree(start, size, pos, stop, cell.tree if cell else None)
        heads.append((size, node))
        cell = cell.tail if cell else None
        start += size
        pos = stop
    require(pos == len(ranks), 'announcement outside released prefix')
    tail = NIL if start == t else operand(cell.hashed if cell else None)
    for size, root in reversed(heads):
        tail = digest(b'list', uints(size)+root+tail)
    return tail


def open_window(history, t, key, lo, hi, *, latest=False):
    spans, _, ranks = plan(t)
    entries = {r: history.archive.entries[t-1-r] for r in ranks}
    words = []
    def send(word):
        words.append(word)
        return word
    require(reconstruct(t, ranks, entries, send, history.archive) == history.head(t),
            'announcement cut differs from the real historical pin')
    cut = query_packet([history.ready[s].root for s in spans], key, lo, hi, latest=latest)
    return encode([[entries[r].singleton+entries[r].promotion for r in ranks], b''.join(words), cut])


def receive(pinned, t, key, lo, hi, packet, *, latest=False):
    require(type(t) is int and 0 <= t < 1 << 64 and len(pinned) == 32, 'invalid old head')
    visible, words, cut = decode(packet)
    spans, ticks, ranks = plan(t)
    require(len(visible) == len(ranks) and type(words) is bytes and not len(words) % 32,
            'incorrect ready catalogue/operand count')
    entries = {}
    for rank, raw in zip(ranks, visible, strict=True):
        tick = t-rank
        require(type(raw) is bytes and len(raw) == 32+32*int(promotion(tick, tick) is not None),
                'incorrect historical announcement')
        entries[rank] = Announcement(tick-1, raw[:32], raw[32:])
    cursor = 0
    def take(_):
        nonlocal cursor
        require(cursor+32 <= len(words), 'missing announcement operand')
        cursor += 32
        return words[cursor-32:cursor]
    require(reconstruct(t, ranks, entries, take) == pinned and cursor == len(words),
            'wrong historical announcement root or unused operand')
    pins = [entries[t-i].promotion if span.height else entries[t-i].singleton
            for span, i in zip(spans, ticks, strict=True)]
    return verify_query(pins, key, lo, hi, cut, latest=latest)
