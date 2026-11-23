"""Encode historical directory nodes once with directly addressable fixed-size type bands."""

from hashlib import sha256
from struct import pack

from cochange_merkle_map import EMPTY, Ref
from packed_digit_runs import require


def directory(states, nodes, *, grouped):
    roots = [((s.births if hasattr(s, "births") else s.owners), s.groups) if grouped else (s,) for s in states]
    live, pending = set(), [r for entries in roots for r in entries]
    while pending:
        ref = pending.pop()
        if ref == EMPTY or ref in live:
            continue
        live.add(ref)
        l, _, v, r = nodes[ref]
        pending.extend((l, r))
        if len(v) == 41:
            pending.append(Ref.read(v))
    width = max(1, (len(live).bit_length() + 7) // 8)
    ordered = sorted(live, key=lambda ref: (len(nodes[ref][2]), ref.digest))
    ids = {ref: i for i, ref in enumerate(ordered, 1)}
    ids[EMPTY] = 0
    by_type = [sum(len(nodes[r][2]) == k for r in ordered) for k in (8, 32, 41)]
    require(sum(by_type) == len(live), "unexpected directory value representation")
    header = b"CCstore1" + pack(">QQQQBB", *by_type, len(roots), width, 2 if grouped else 1)
    size = len(header)
    tag = sha256(header)
    def pointer(ref):
        return ids[ref].to_bytes(width, "big")
    for ref in ordered:
        l, k, v, r = nodes[ref]
        value = pointer(Ref.read(v)) if len(v) == 41 else v
        row = k.to_bytes(32, "big") + ref.wire() + pointer(l) + pointer(r) + value
        size += len(row)
        tag.update(row)
    for entries in roots:
        state = b"".join(pointer(r) for r in entries)
        tag.update(state); size += len(state)
    return dict(bytes=size, address_bytes=width, owner_nodes=by_type[0], posting_nodes=by_type[1],
                group_nodes=by_type[2], unique_hash_words=len(live), releases_including_genesis=len(roots),
                sha256=tag.hexdigest())


def locator(hints, epoch):
    """Fixed-width sorted current owner hints, plus a parent and creation epoch per group."""
    groups = max(hints.parents, default=-1) + 1
    gw = max(1, (groups.bit_length() + 7) // 8)
    ew = max(1, (epoch.bit_length() + 7) // 8)
    h = sha256(b"CChints1")
    for key in sorted(hints.current):
        h.update(key.to_bytes(32, "big") + hints.current[key].to_bytes(gw, "big") + hints.first[key].to_bytes(ew, "big"))
    for gid in sorted(hints.parents):
        when, previous = hints.parents[gid]
        h.update((0 if previous is None else previous + 1).to_bytes(gw, "big") + when.to_bytes(ew, "big"))
    return dict(current_key_entries=len(hints.current), parent_entries=len(hints.parents),
                bytes=8 + len(hints.current) * (32 + gw + ew) + len(hints.parents) * (gw + ew), sha256=h.hexdigest())


def shared_original(s):
    # Read archive, shared by all directory layouts, with every true chronological history handle.
    # Count each unique typed group/posting history once. The raw RFC leaf table supplies atom payload hashes.
    histories, parts, heads = {}, {}, set()
    def visit_history(n):
        if n.ref in histories:
            return
        histories[n.ref] = n
        if n.children:
            for c in n.children:
                visit_history(c)
    def visit_part(n):
        if n is None or n.item in parts:
            return
        parts[n.item] = n
        visit_history(n.history)
        visit_part(n.left); visit_part(n.right)
    for _, versions in s.ordinary.versions.values():
        for p in versions:
            heads.add(p.item)
            visit_part(p)
    iw = max(1, (len(histories).bit_length() + 7) // 8)
    pw = max(1, (len(parts).bit_length() + 7) // 8)
    # History: first,last,count+root+two fixed-width child IDs. Part: start,inputs,height,term digest,
    # history pointer and two Part child pointers. A sorted heads table maps full native key-head hash to Part.
    n = len(s.raw)
    raw_body = sum(map(len, s.raw))
    raw_index = 8 * (n + 1) + 32 * (2 * n - n.bit_count())
    storage = ((56 + 2 * iw) * len(histories) + (52 + iw + 2 * pw) * len(parts) + (32 + pw) * len(heads))
    return dict(raw_bytes=raw_body, offset_and_rfc_hash_bytes=raw_index, history_nodes=len(histories),
                posting_parts=len(parts), published_terminal_items=len(heads), posting_tables_bytes=storage,
                shared_read_archive_bytes=raw_body + raw_index + storage,
                extra_producer_state="originating mapper, frame construction, current MMB carry manager and application source material")
