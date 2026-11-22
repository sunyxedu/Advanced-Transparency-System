"""Check worst-step hash counts, arbitrary old cuts and altered shared-prefix evidence."""

from itertools import combinations
import json

from banded_peak_log import Layout, verify_batch
from binary_batch_cost import minimax_internal_hashes
from buffered_belt_log import BufferedLayout, BufferedLog, verify_monitor, verify_shared
from check_banded_peak_log import cut_counts, extra, reject
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


class Counted(TreeHash):
    calls = 0

    @classmethod
    def join(cls, left, right):
        cls.calls += 1
        return TreeHash.join(left, right)


def symbolic():
    checks = 0
    for exponent in range(2, 64):
        limit = (1 << exponent) - 1
        p = BufferedLayout(limit)
        b = p.width.bit_length() - 1
        for n in {p.width - 1, max(p.width - 1, limit - (limit + 1) % p.width)}:
            assert 0 < n <= limit and n % p.width == p.width - 1
            counts = cut_counts(p.tree(n))
            excess = extra(n, counts)
            assert counts[b-1] - (((n-1) >> (b-1)) + 1) >= b - 2
            assert max(b - 2, 0) <= excess <= 2 * b + 4
            checks += 1
    return checks


def growth_boundaries():
    layout = BufferedLayout()
    log = BufferedLog(layout, domain=Counted)
    ordinary = Directory(TreeHash, True)
    saved, maximum = {}, 0
    widths = set()
    stops = {v + offset for v in (4, 16, 256, 65536) for offset in (-1, 0, 1)}
    for i in range(65537):
        raw = i.to_bytes(4, "big")
        before = Counted.calls
        issued = log.append(raw)
        maximum = max(maximum, Counted.calls - before)
        ordinary.append_leaf(TreeHash.leaf(raw))
        widths.add(layout.width_at(i))
        n = i + 1
        if n in stops:
            saved[n] = issued
            indices = (0, n - 1)
            verify_batch(layout, n, issued, indices, (bytes(4), raw), log.prove_batch(n, indices))
            verify_shared(layout, n, issued, Layout(), n, ordinary.root(),
                          log.link(layout, n, Layout(), n))
    for n, issued in saved.items():
        verify_shared(layout, n, issued, layout, len(log.leaves), log.root,
                      log.link(layout, n, layout, len(log.leaves)))
    assert maximum <= BufferedLog.STEPS + 7 and widths == {2, 4, 8, 16, 32}
    return dict(heads=len(log.leaves), widths=sorted(widths), historical_boundaries=len(saved),
                maximum_per_append=maximum)


def monitoring():
    layout = BufferedLayout()
    log = BufferedLog(layout)
    heads = [log.root]
    for i in range(8192):
        heads.append(log.append(i.to_bytes(4, "big")))
    digests = local_peak = boundary_peak = cases = 0
    for n in range(1, len(heads)):
        for m in sorted({n-1, n // 11 if n % 251 == 0 else n-1, max(0, n-5), n}):
            packet = log.monitor_link(m, n)
            verify_monitor(layout, m, heads[m], n, heads[n], packet)
            cases += 1
            if m == n - 1:
                digests += len(packet)
                if layout.partition(n)[:2] == layout.partition(m)[:2]:
                    local_peak = max(local_peak, len(packet))
                else:
                    boundary_peak = max(boundary_peak, len(packet))
            if n % 31 == 0:
                reject(lambda: verify_monitor(layout, m, heads[m], n, heads[n], packet + (b"X" * 32,)))
                reject(lambda: verify_monitor(layout, m, heads[m], n, b"Y" * 32, packet))
                if packet:
                    reject(lambda: verify_monitor(layout, m, heads[m], n, heads[n], packet[:-1]))
                    for j in {0, len(packet)-1}:
                        changed = (*packet[:j], b"Z" * 32, *packet[j+1:])
                        reject(lambda: verify_monitor(layout, m, heads[m], n, heads[n], changed))
    assert boundary_peak > local_peak
    return dict(heads=len(heads)-1, verified_links=cases, sequential_digests=digests,
                maximum_within_block=local_peak, maximum_crossing_block=boundary_peak)


def run(limit):
    p, rfc = BufferedLayout(limit), Layout()
    log, ordinary = BufferedLog(p, domain=Counted), Directory(TreeHash, True)
    raw = tuple(i.to_bytes(4, "big") for i in range(limit))
    roots, standards = [TreeHash.empty], [TreeHash.empty]
    maximum = hashes = live_queries = links = 0
    for n, record in enumerate(raw, 1):
        before = Counted.calls
        roots.append(log.append(record))
        delta = Counted.calls - before
        assert delta <= BufferedLog.STEPS + 5 + 2
        hashes += delta
        maximum = max(maximum, delta)
        ordinary.append_leaf(TreeHash.leaf(record))
        standards.append(ordinary.root())
        if n in (1, limit) or n % p.width in (0, 1, p.width - 1):
            # A publisher that stops here has no opportunity to finish the open conversion.
            indices = tuple(sorted({0, n // 2, n - 1}))
            values = tuple(raw[i] for i in indices)
            verify_batch(p, n, roots[n], indices, values, log.prove_batch(n, indices))
            proof = log.link(p, n, rfc, n)
            verify_shared(p, n, roots[n], rfc, n, standards[n], proof)
            live_queries += 1
            links += 1

    requests = 0
    for n in range(1, min(limit, 10) + 1):
        counts = cut_counts(p.tree(n))
        for k in range(1, n + 1):
            worst = 0
            for indices in combinations(range(n), k):
                evidence = log.prove_batch(n, indices)
                verify_batch(p, n, roots[n], indices, tuple(raw[i] for i in indices), evidence)
                worst = max(worst, len(evidence) + k - 1)
                requests += 1
            assert worst == min(k*j+m-1 for j, m in enumerate(counts))
            assert worst <= minimax_internal_hashes(n, k) + 2*p.width.bit_length() + 2

    cutoffs = sorted({*range(min(limit, 16) + 1), limit // 2, max(0, limit - 1), limit})
    for m in cutoffs:
        for n in cutoffs:
            if m <= n:
                for old, old_hashes, new, new_hashes in ((rfc, standards, p, roots), (p, roots, p, roots),
                                                         (p, roots, rfc, standards)):
                    evidence = log.link(old, m, new, n)
                    verify_shared(old, m, old_hashes[m], new, n, new_hashes[n], evidence)
                    reject(lambda: verify_shared(old, m, old_hashes[m], new, n, new_hashes[n],
                                                 evidence + (b"z" * 32,)))
                    if evidence:
                        reject(lambda: verify_shared(old, m, old_hashes[m], new, n, new_hashes[n],
                                                     (b"z" * 32, *evidence[1:])))
                    links += 1
    reject(lambda: log.append(b"past capacity"))
    assert len(log.leaves) == limit and log.root == roots[-1]
    return dict(capacity=limit, block=p.width, internal_hashes=hashes, maximum_per_append=maximum,
                immediate_batch_reads=live_queries, historical_batch_reads=requests, prefix_links=links)


if __name__ == "__main__":
    print(json.dumps(dict(symbolic_cutoffs=symbolic(), growth=growth_boundaries(), monitor=monitoring(),
                          cases=[run(n) for n in (3, 17, 255, 4096)]),
                     sort_keys=True))
