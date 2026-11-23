"""Reuse one original stock gap catalogue while supplying selected intervals or retained records literally."""

from bisect import bisect_right
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint, verified_journal
import external_prefix_caps as caps
from native_reorder_tape import natural, take
from packed_digit_runs import require
import partial_raw_gap_service as primary
from partial_wasm_guard import evaluate
from raw_sha_opening import IV, segment


def geometry(prepared):
    rows = []
    for wire, ids in prepared:
        f = BytesIO(wire)
        n, ng = natural(f), natural(f)
        require(ng == len(ids), "different signed gap plan")
        pos, gaps = 0, []
        for i in ids:
            start = pos + natural(f)
            count = natural(f)
            gaps.append((i, start, count, take(f, 32)))
            pos = start + count
        rows.append((n, gaps))
    return rows


def _selector(ids):
    encoded = bytearray()
    at = end = 0
    while at < len(ids):
        start = ids[at]
        stop = at + 1
        while stop < len(ids) and ids[stop] == ids[stop - 1] + 1:
            stop += 1
        encoded.extend(varint(start - end))
        encoded.extend(varint(stop - at))
        end = ids[stop - 1] + 1
        at = stop
    return bytes(encoded)


def _indices(blob, total):
    f, ids, end = BytesIO(blob), [], 0
    while len(ids) < total:
        start = end + natural(f)
        count = natural(f)
        require(1 <= count <= total - len(ids) and (not ids or start > end), "invalid gap proof selectors")
        end = start + count
        require(end <= 1 << 32, "oversized gap proof selectors")
        ids.extend(range(start, end))
    require(not f.read(1), "unused gap selectors")
    return ids


def make(rows, planned, tree, dates, signature, returned, receipt, *, row_cache=None, fact_cache=(),
         installed=False, sparse=False, allowed=None, pages=None):
    row_cache = {} if row_cache is None else row_cache
    heads, data, outputs = bytearray(), bytearray(), bytearray()
    facts, ids, hidden = [], [], set()
    active_pages = set()
    def eligible(i, idx):
        return i not in row_cache and i not in returned and (allowed is None or idx in allowed)
    if sparse and pages is not None:
        active_pages = {bisect_right(pages.ends, idx) for i, (_, row_gaps) in enumerate(planned[:dates[-1]])
                        for idx, _, _, _ in row_gaps if eligible(i, idx)}
    for i, (row, (n, gaps)) in enumerate(zip(rows[:dates[-1]], planned[:dates[-1]], strict=True)):
        require(len(row) == n and (i not in row_cache or row_cache[i] == row), "different cached source row")
        in_cache = i in row_cache
        if not in_cache:
            heads.extend(varint(n))
        if sparse and pages is not None:
            active = [g for g in gaps if bisect_right(pages.ends, g[0]) in active_pages]
        elif sparse:
            active = [g for g in gaps if eligible(i, g[0])]
        else:
            active = gaps
        heads.extend(varint(len(active)))
        pos = 0
        cv = IV
        native = b"\x00" + row
        for g in active:
            idx, start, count, after = g
            require(idx == len(facts) if not sparse else not ids or idx > ids[-1], "unordered original gap catalogue")
            ids.append(idx)
            hide = eligible(i, idx)
            heads.extend(varint(start - pos))
            heads.extend(varint(count if sparse and pages is None else 2 * count + int(hide)))
            first, last = 64 * start, 64 * (start + count)
            prefix = native[64 * pos:first]
            before = segment(cv, pos, prefix, final=False)
            leaf = TreeHash.leaf(primary.statement(start, count, before, after))
            facts.append(leaf)
            if not in_cache:
                data.extend(native[max(1, 64 * pos):first])
                if hide:
                    outputs.extend(after)
                    hidden.add(leaf)
                else:
                    data.extend(native[max(1, first):last])
            cv, pos = after, start + count
        if not in_cache:
            data.extend(native[max(1, 64 * pos):])
    unopened = hidden - set(fact_cache)
    side = selector = b""
    if pages is None:
        tag = b"RGfew001" if sparse else b"RGflex01"
        if unopened:
            side = primary.proof(tree, ids)
            selector = _selector(ids) if sparse else b""
    elif sparse:
        tag = b"RGpgsel1"
        if unopened:
            indices = sorted(active_pages)
            counts = [pages.ends[i] - (pages.ends[i - 1] if i else 0) for i in indices]
            require(sum(counts) == len(facts), "selected native pages cross the requested history")
            selector = caps.encode([_selector(indices), counts])
            side = primary.proof(pages.tree, indices)
    else:
        tag = b"RGpgall1"
        if unopened:
            page_plan, side = pages.prefix(len(facts))
            selector = caps.encode(page_plan)
    result = [tag, signature, dates, bytes(heads), bytes(outputs), bytes(data),
              b"" if installed or not unopened else receipt, side]
    if sparse or pages is not None:
        result.append(selector)
    return result


def _record(index, heads, states, data, cache, hidden_only):
    held = cache.get(index)
    require(held is None or type(held) is bytes, "invalid retained original record")
    n = natural(heads) if held is None else len(held)
    count = natural(heads)
    size = n + 1
    require(n <= (4 << 20) - 12 and count <= size // 64, "oversized relative-gap source")
    native = bytearray(size)
    if held is not None:
        native[1:] = held
    present = bytearray([1]) * ((size + 63) // 64)
    def literal(a, b):
        if held is None and b > max(a, 1):
            native[max(a, 1):b] = take(data, b - max(a, 1))
        return bytes(native[a:b])
    facts, hidden, terms = [], [], []
    cv, pos = IV, 0
    for _ in range(count):
        start = pos + natural(heads)
        param = natural(heads)
        width, hide = (param, True) if hidden_only else divmod(param, 2)
        end = start + width
        require(width and end <= size // 64 and (not hide or held is None), "invalid relative-gap geometry")
        before = segment(cv, pos, literal(64 * pos, 64 * start), final=False)
        if hide:
            after = take(states, 32)
            present[start:end] = bytes(width)
        else:
            after = segment(before, start, literal(64 * start, 64 * end), final=False)
        fact = primary.statement(start, width, before, after)
        leaf = TreeHash.leaf(fact)
        terms.append(fact[8:])
        facts.append(leaf)
        if hide:
            hidden.append(leaf)
        cv, pos = after, end
    leaf = segment(cv, pos, literal(64 * pos, size), final=True)
    return bytes(native[1:]), bytes(present), leaf, facts, hidden, terms


def _check_pages(journal, encoded, terms, side, sparse):
    from raw_gap_pages import accept_pages, page_leaf
    if not sparse:
        accept_pages(journal, caps.decode(encoded), terms, side)
        return
    require(len(journal) == 44 and journal[:8] == b"RGpages1", "wrong stock page journal")
    selectors, counts = caps.decode(encoded)
    require(type(counts) is list and all(type(x) is int and 0 < x <= 1 << 24 for x in counts)
            and sum(counts) == len(terms), "wrong selected page counts")
    ids = _indices(selectors, len(counts))
    leaves, at = {}, 0
    for i, size in zip(ids, counts, strict=True):
        leaves[i] = page_leaf(terms[at:at + size])
        at += size
    siblings = BytesIO(side)
    value = primary.cover_hash(int.from_bytes(journal[8:12]), ids, leaves.__getitem__,
                               lambda _, __: take(siblings, 32))
    require(value == journal[12:] and not siblings.read(1), "selected native gap pages did not authenticate")


def read(trust, role, dates, queries, packet, image, host, guard, notes, *, row_cache=None, fact_cache=(),
         installed_journal=None):
    tags = (b"RGflex01", b"RGfew001", b"RGpgall1", b"RGpgsel1")
    require(type(packet) is list and packet and packet[0] in tags, "wrong gap source envelope")
    sparse = packet[0] in (b"RGfew001", b"RGpgsel1")
    paged = packet[0] in (b"RGpgall1", b"RGpgsel1")
    require(len(packet) == 8 + bool(sparse or paged) and dates and dates == packet[2] and all(type(p) is bytes for p in packet[3:]),
            "invalid flexible native packet")
    _, signature, _, geometry_wire, state_wire, body_wire, receipt, side = packet[:8]
    row_cache = {} if row_cache is None else row_cache
    heads, states, data = map(BytesIO, (geometry_wire, state_wire, body_wire))
    raw, masks, leaves, facts, omitted, terms = [], [], [], [], [], []
    for i in range(dates[-1]):
        row, marked, leaf, part, hidden, page_terms = _record(i, heads, states, data, row_cache, sparse and not paged)
        raw.append(row)
        masks.append(marked)
        leaves.append(leaf)
        facts.extend(part)
        omitted.extend(hidden)
        if paged:
            terms.extend(page_terms)
    require(not heads.read(1) and not states.read(1) and not data.read(1), "unused flexible stream input")
    available = set(fact_cache)
    if any(v not in available for v in omitted):
        if installed_journal is None:
            require(receipt, "missing genuine gap verifier")
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / "native.receipt"
                path.write_bytes(receipt)
                journal = verified_journal(host, image, path)
        else:
            require(not receipt, "repeated prechecked gap receipt")
            journal = installed_journal
        if paged:
            _check_pages(journal, packet[8], terms, side, sparse)
        else:
            ids = _indices(packet[8], len(facts)) if sparse else range(len(facts))
            primary.accept_facts(journal, ids, facts, side)
    else:
        require(not receipt and not side and (not (sparse or paged) or not packet[8]), "unused proof for known or literal transitions")
    issued, signed_size = primary.raw_context(trust, dates, queries, signature, leaves, notes)
    labels, _ = evaluate(guard, raw, masks)
    def result_row(i):
        require(all(masks[i]), "requested complete raw row has hidden bytes")
        return raw[i]
    answers, returned = primary.answer(trust, role, dates, queries, issued, leaves, labels, result_row)
    # Every literal edge was evaluated and every omitted one was already trusted or just authenticated.
    stats = dict(records=len(raw), queries=len(queries), all_facts=len(facts), hidden=len(omitted),
                 hidden_distinct=len(set(omitted)), known_hidden=len(set(omitted) & available),
                 cached_rows=sum(i in row_cache for i in range(len(raw))),
                 cached_raw_bytes=sum(len(x) for i, x in row_cache.items() if i < len(raw)),
                 geometry_bytes=len(geometry_wire), sent_poststates=len(state_wire) // 32,
                 literal_bytes=len(body_wire), proof_frontier_bytes=len(side), receipt_bytes=len(receipt),
                 catalogue_mode=packet[0].decode(), selector_bytes=len(packet[8]) if sparse or paged else 0,
                 signed_size=signed_size, output_rows=len(returned))
    return answers, stats, frozenset(facts)
