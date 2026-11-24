"""Share original bodies across genuine historic answers; price licensed body hashes or reconstruct them from raw groups."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from native_payload_peeling import anchors, plan, recover, split_byte
from packed_digit_runs import require
from payload_match_game import pack_class, unpack_class
from rank_page_cover import Directory
import shared_manifest_source as carry
from shared_order_source import records


def positions(rows, queries):
    by_key = defaultdict(list)
    for p, (_, names) in enumerate(rows):
        for name in names:
            by_key[name].append(p)
    wanted = set()
    answers = []
    for _, _, _, name, lo, hi, latest, _ in queries:
        chain = by_key.get(route(name).to_bytes(32, "big"), ())
        a, b = bisect_left(chain, lo), bisect_left(chain, hi)
        span = chain[max(a, b - 1) if latest else a:b]
        answers.append(span)
        wanted.update(span)
    return answers, sorted(wanted)


def aliases(data):
    ids, assigned, unique = [], {}, []
    for v in data:
        if v not in assigned:
            assigned[v] = len(unique)
            unique.append(v)
        ids.append(assigned[v])
    return (None if len(unique) == len(data) else ids), unique


def alias_ids(table, n):
    if table is None:
        return list(range(n)), n
    require(type(table) is list and len(table) == n, "wrong content alias count")
    fresh = 0
    for i in table:
        require(type(i) is int and 0 <= i <= fresh, "noncanonical content alias")
        fresh += i == fresh
    require(fresh < n, "redundant all-distinct alias table")
    return table, fresh


def schedule(groups, needed, indices, count):
    where = dict(zip(needed, indices, strict=True))
    supports = [{where[p] for p in g.positions if p in where} for g in groups]
    def price(e, _):
        root = groups[e]
        return (2 if root.raw else 3) * (len(root.positions) - 1).bit_length() + (not root.raw)
    return plan(count, supports, price)


def bucket_bodies(bodies, step):
    by_length = defaultdict(list)
    for body in bodies:
        by_length[len(body)].append(int.from_bytes(body, "big"))
    return [[n, len(values), pack_class(1 << (8 * n), step, values)] for n, values in sorted(by_length.items())]


def read_buckets(targets, step, hints):
    require(type(step) is int and step in (1, 16, 256) and type(hints) is list, "unapproved candidate budget")
    left = len(targets)
    result = {}
    last_size = -1
    calls = 0
    for size, count, data in hints:
        require(type(size) is int and size > last_size and type(count) is int and 0 < count <= left and type(data) is bytes,
                "invalid candidate length group")
        # Even a fully enumerated class has at most step*count candidates. Otherwise the transmitted low portions bound size.
        require(size <= len(data) + ((step * count).bit_length() + 7) // 8 + 1, "unsupported candidate body length")
        last_size = size
        left -= count
        highest = object()
        before = len(result)
        for x in unpack_class(1 << (8 * size), count, step, data):
            if size == 0:
                body, h = b"", TreeHash.leaf(b"")
            else:
                hi, lo = divmod(x, 256)
                if hi != highest:
                    prefix = hi.to_bytes(size - 1, "big")
                    initial = sha256(b"\0" + prefix)
                    highest = hi
                candidate = bytes([lo])
                checked = initial.copy()
                checked.update(candidate)
                h = checked.digest()
                body = prefix + candidate if h in targets else None
            calls += 1
            if h in targets:
                require(h not in result, "nonunique authenticated candidate")
                result[h] = body
        require(len(result) - before == count, "incomplete or incorrect candidate class")
    require(left == 0 and set(result) == targets and calls <= step * len(targets), "incomplete original content")
    return result, calls


def build(s, manifests, setup, queries, mode, *, back=0, step=256):
    if mode in ("predict", "peel", "split-literal"):
        require(type(back) is int and 0 <= back <= 32, "unapproved omitted-byte offset")
    if mode == "held-buckets":
        require(type(step) is int and step in (1, 16, 256), "unapproved candidate budget")
    _, needed = positions(setup[-1], queries)
    vals = [s.raw[p] for p in needed]
    table, bodies = aliases(vals)
    reduced = list(setup)
    if mode.startswith("held"):
        if mode == "held-buckets":
            child = [step, bucket_bodies(bodies, step)]
        elif mode == "held-sorted":
            child = sorted(bodies)
        else:
            require(mode == "held-order", "unknown held body mode")
            child = bodies
    else:
        must = set(needed)
        reduced[-1] = [[None if p in must else h, names] for p, (h, names) in enumerate(setup[-1])]
        if mode == "elide":
            child = [table, bodies]
        elif mode == "elide-repeated":
            child = vals
        elif mode == "predict":
            # A conventional lossless control. Choose one modal byte, then supply all deviations; no hash trials.
            pieces = [split_byte(v, back) if v else (None, b"") for v in bodies]
            counts = defaultdict(int)
            for _, byte in pieces:
                if byte:
                    counts[byte[0]] += 1
            default = max(counts, key=counts.get, default=0)
            child = [back, table, [p for p, _ in pieces], default,
                     [[i, byte[0]] for i, (_, byte) in enumerate(pieces) if byte and byte[0] != default]]
        else:
            require(mode in ("peel", "split-literal"), "unknown peeling mode")
            ids, count = alias_ids(table, len(needed))
            stages = schedule(anchors(manifests, reduced[-1]), needed, ids, count)
            missing, tail = list(bodies), bytearray()
            for i, e in stages:
                if e is not None:
                    if bodies[i]:
                        missing[i], v = split_byte(bodies[i], back)
                        tail.extend(v)
                    else:
                        missing[i] = None
            child = [back, table, missing, bytes(tail) if mode == "split-literal" else b""]
    return [b"CPbody02", mode, reduced, child]


def read(trust, host, notes, queries, envelope, *, role="ordinary"):
    tag, mode, setup, body = envelope
    require(tag == b"CPbody02" and setup[0] == b"TSHsrc01" and role in ("ordinary", "grouped"),
            "incorrect CARRY payload")
    _, cert, signature, normalized, proposed = setup
    with TemporaryDirectory() as tmp:
        receipt = Path(tmp) / "original.receipt"
        receipt.write_bytes(cert)
        src = carry.verify(trust, receipt, host, signature, normalized, notes)
    require(len(proposed) == src.binary[1].state.size, "wrong signed raw horizon")
    pins = {src.binary[1].state.size: src.binary[1].state.raw}
    for i, n, raw, _, lo, hi, latest, auxiliary in queries:
        require(type(i) is int and 0 <= i < len(src.binary_views) and type(n) is int and
                type(lo) is int and type(hi) is int and 0 <= lo <= hi <= n <= src.binary_views[i].size
                and type(latest) is bool and type(raw) is bytes and len(raw) == 32
                and auxiliary == (src.binary_views[i].mapping if role == "ordinary" else src.grouped_views[i].root),
                "wrong original auxiliary or time window")
        require(pins.setdefault(n, raw) == raw, "contradictory held raw prefix")
    groups = anchors(src.manifests, proposed)
    answer, needed = positions(proposed, queries)
    picked = set(needed)
    hashes = [row[0] for row in proposed]
    held = mode in ("held-buckets", "held-sorted", "held-order")
    for p, h in enumerate(hashes):
        require((type(h) is bytes and len(h) == 32) if held or p not in picked else h is None,
                "wrong disclosed/elided original hash")
    stats = dict(output_positions=len(needed), trial_leaves=0, trial_native_blocks=0, peeled=0, literals=0)
    result = {}
    if held:
        targets = {hashes[p] for p in needed}
        if mode == "held-buckets":
            found, stats["trial_leaves"] = read_buckets(targets, *body)
        else:
            require(type(body) is list and len(body) == len(targets), "wrong number of returned contents")
            found = {TreeHash.leaf(v): v for v in body}
            require(set(found) == targets, "missing original raw content")
        result = {p: found[hashes[p]] for p in needed}
    elif mode == "elide-repeated":
        require(type(body) is list and len(body) == len(needed), "wrong original body count")
        for p, v in zip(needed, body, strict=True):
            result[p] = v
            hashes[p] = TreeHash.leaf(v)
    else:
        if mode == "elide":
            table, parts = body
        elif mode == "predict":
            back, table, pieces, default, changes = body
            require(type(back) is int and 0 <= back <= 32 and type(default) is int and 0 <= default < 256
                    and type(pieces) is list and type(changes) is list, "malformed literal residual stream")
            correction = {}
            for i, byte in changes:
                require(type(i) is int and 0 <= i < len(pieces) and i not in correction and pieces[i] is not None
                        and type(byte) is int and 0 <= byte < 256 and byte != default, "invalid byte exception")
                correction[i] = byte
            parts = []
            for i, p in enumerate(pieces):
                if p is None:
                    parts.append(b"")
                else:
                    require(type(p) is bytes, "invalid predictor chunk")
                    off = max(0, len(p) - back)
                    parts.append(p[:off] + bytes([correction.get(i, default)]) + p[off:])
        else:
            require(mode in ("peel", "split-literal"), "unknown source reconstruction mode")
            back, table, parts, trailer = body
            require(type(back) is int and 0 <= back <= 32 and type(trailer) is bytes and
                    (mode != "peel" or not trailer), "unapproved native guess or unused trailer")
        ids, count = alias_ids(table, len(needed))
        require(type(parts) is list and len(parts) == count, "incomplete raw class fills")
        by_id = defaultdict(set)
        for p, i in zip(needed, ids, strict=True):
            by_id[i].add(p)
        stages = ([(i, None) for i in range(count)] if mode in ("elide", "predict")
                  else schedule(groups, needed, ids, count))
        at = 0
        for i, e in stages:
            part = parts[i]
            if e is None:
                require(type(part) is bytes, "unavailable complete raw seed")
                raw = part
                h = TreeHash.leaf(raw)
                stats["literals"] += 1
            elif mode == "split-literal":
                if part is None:
                    raw = b""
                else:
                    require(type(part) is bytes and at < len(trailer), "missing source suffix byte")
                    off = max(0, len(part) - back)
                    raw = part[:off] + trailer[at:at + 1] + part[off:]
                    at += 1
                h = TreeHash.leaf(raw)
            else:
                raw, h, calls, blocks = recover(part, back, groups[e], by_id[i], hashes)
                stats["peeled"] += 1
                stats["trial_leaves"] += calls
                stats["trial_native_blocks"] += blocks
            for p in by_id[i]:
                hashes[p] = h
                result[p] = raw
        if mode == "split-literal":
            require(at == len(trailer), "surplus raw suffixes")
    # Validate every provisional coordinate, not just the digest which happened to select a candidate.
    chronological = Directory(TreeHash, False)
    if 0 in pins:
        require(pins[0] == TreeHash.empty, "different original empty tree")
    labeled = []
    for i, ((_, names), h) in enumerate(zip(proposed, hashes, strict=True)):
        chronological.append_leaf(h)
        if i + 1 in pins:
            require(chronological.root() == pins[i + 1], "different independently held old raw root")
        if names:
            labeled.append([i, h, [int.from_bytes(k, "big") for k in names]])
    require(chronological.root() == src.binary[1].state.raw, "restored data differs from the independently signed raw tree")
    records(src.manifests, labeled)
    stats["distinct_bodies"] = len({hashes[p] for p in needed})
    return [tuple((p, result[p]) for p in seq) for seq in answer], stats
