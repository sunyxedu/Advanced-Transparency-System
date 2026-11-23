"""Independently serialize joined-run facts, price every partition, and inspect the real native span book."""

from itertools import accumulate
import json
from math import inf
from random import Random
from struct import pack

from native_span_costs import Page, all_prover_costs, measured_pages
from sha256_prefix_work import padded


def chunks(row, mask, at):
    out = []
    for i, (a, n) in enumerate(row):
        if i and mask >> at & 1:
            prev = sum(out[-1][1]) + out[-1][0]
            out[-1][1].extend((a - prev, n))
        else:
            out.append((a, [n]))
        at += i > 0
    return out, at


def actual(pages, mask):
    cost, at = 2 * (len(pages) - 1), 0
    for records in pages:
        all_spans = []
        for row in records:
            spans, at = chunks(row, mask, at)
            all_spans.extend(spans)
        body = bytearray(b"\x00RSbatch1" + pack(">I", len(all_spans)))
        for start, spans in all_spans:
            cost += sum(spans)
            body.extend(pack(">III", start, sum(spans), len(spans)) + bytes(32))
            for j, size in enumerate(spans):
                body.extend(pack(">I", size))
                if j % 2:
                    body.extend(bytes(64 * size))
            body.extend(bytes(32))
        cost += len(padded(bytes(body))) // 64
    return cost


def math():
    rng = Random(18924)
    partitions = stress = 0
    for _ in range(200):
        pages = []
        remaining = 10
        for _ in range(rng.randint(1, 4)):
            page = []
            for _ in range(rng.randint(1, 3)):
                row, last = [], 0
                count = 1 + rng.randint(0, min(remaining, 3))
                remaining -= count - 1
                for _ in range(count):
                    a, size = last + rng.randint(1, 4), rng.randint(1, 4)
                    row.append((a, size))
                    last = a + size
                page.append(row)
            pages.append(page)
        result = all_prover_costs(list(map(Page.from_records, pages)))
        brute = [inf] * len(result)
        for mask in range(1 << (len(result) - 1)):
            t = mask.bit_count()
            brute[t] = min(brute[t], actual(pages, mask))
            partitions += 1
        assert result == brute
    for _ in range(80):
        pages = []
        for _ in range(rng.randint(1, 7)):
            n = rng.randint(12, 46)
            costs = sorted(rng.randrange(1, 6) for _ in range(n))
            pages.append(Page(5 * n, n + 1, (0, *accumulate(costs))))
        slow = [2 * (len(pages) - 1)]
        for p in pages:
            new = [inf] * (len(slow) + len(p.bridge_prefix) - 1)
            for i, x in enumerate(slow):
                for j in range(len(p.bridge_prefix)):
                    new[i + j] = min(new[i + j], x + p.price(j))
            slow = new
        assert slow == all_prover_costs(pages)
        stress += len(slow)
    return dict(complete_mark_patterns=partitions, residue_dynamic_program_outputs=stress)


def real():
    from check_raw_gap_service import prim
    import external_prefix_caps as caps
    from raw_span_projection import SpanBook
    home, s, _ = prim("sabre", 464)
    schedule = caps.decode((home / "b3657/schedule").read_bytes())
    dates = [v.size for v in s.views["ordinary"][1:]]
    source_blocks = sum(len(padded(b"\x00" + row)) // 64 for row in s.raw)
    controls = {}
    for threshold in (0, 1, 2, 4, 1000):
        book = SpanBook(s.raw, schedule, dates, threshold)
        item = measured_pages(book)
        item.update(reader_all_partial=source_blocks + item["reader_over_full_sha_all_partial"],
                    source_journal=book.journal.hex(), original_input_bytes=len(book.job))
        controls[threshold] = item
    # One stable nonempty page per actually issued source release. The guest permits >256 terms;
    # fixed pages here must not be silently identified with SpanBook's extra 256-term flushes.
    epoch_pages = []
    start = 0
    for end in dates:
        if any(schedule[start:end]):
            epoch_pages.append(Page.from_records(schedule[start:end]))
        start = end
    optimal = all_prover_costs(epoch_pages)
    return dict(native_leaf_blocks=source_blocks, actual_source_size=464,
                stable_pages=len(epoch_pages), all_stable_page_pareto=optimal,
                actual_book_controls=controls)


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("task", choices=("math", "real"))
    args = p.parse_args()
    print(json.dumps(math() if args.task == "math" else real(), indent=2))
