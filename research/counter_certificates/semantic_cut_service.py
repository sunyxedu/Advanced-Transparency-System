"""Combine original issued BI head descriptors, one real mapper prefix and a joint signed-raw proof."""

from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import binary_historical_control as binary
from check_ct_certified_service import policy
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
import rank_batch_service as native
import rank_envelope_batch as raw
import semantic_cut_headers as headers
from semantic_cut_replay import EMPTY, EMPTY_TAIL, Gap, Head, determine, interval, positions, required_prefixes
import shared_issuance_cover as issuance
from vindex_history import uint


def _dated_directory(archive, epoch, keys):
    ends = {}
    size = archive.states[epoch].state.size
    for key in keys:
        k = route(key)
        clocks, versions = archive.versions.get(k, ((), ()))
        j = bisect_right(clocks, size) - 1
        if j >= 0:
            ends[k] = SimpleNamespace(top=versions[j])
    args = SimpleNamespace(base=SimpleNamespace(index=SimpleNamespace(ends=ends)), native=[archive.native[epoch]])
    return native.directory(args, keys)


def _basis(source, reqs, samples, issued):
    final = source[1].state
    require(all(uint(x) and 0 < x <= source[1].index for x in samples)
            and all(a < b for a, b in zip(samples, samples[1:])), "invalid observed cutoff selection")
    ids = sorted({r[0] for r in reqs} | set(samples))
    views = issuance.verify(source, ids, issued)
    pins, families = native.requests_at(reqs, views, final)
    for view in views.values():
        require(pins.setdefault(view.size, view.raw) == view.raw, "inconsistent original raw checkpoint")
    windows = {k: [(lo, hi, last) for _, lo, hi, last in qs] for k, qs in families.items()}
    return final.size, views, pins, windows


def _gaps(n, samples, views, windows, paths, first):
    by_key = {k: [] for k in windows}
    previous = dict.fromkeys(windows, EMPTY if first else EMPTY_TAIL)
    start = 0
    for i, path in zip(samples, paths, strict=True):
        view = views[i]
        require(start < view.size <= n, "nonincreasing sampled raw sizes")
        if first:
            roots = native.directory_read(view.mapping, windows, path)
            values = {k: Head(v[0].count, v[0].first, v[0].last) if v else EMPTY for k, v in roots.items()}
        else:
            values = headers.read(view.mapping, windows, view.size, path)
        for k, after in values.items():
            by_key[k].append(Gap.between(start, view.size, previous[k], after))
            previous[k] = after
        start = view.size
    if start < n:
        for k in windows:
            by_key[k].append(Gap.between(start, n, previous[k], None))
    return by_key


def occurrences(names, windows):
    bits = dict.fromkeys(windows, 0)
    for i, row in enumerate(names):
        for k in set(row).intersection(bits):
            bits[k] |= 1 << i
    return bits


def _answered(reqs, gaps, observed, end):
    visible = interval(0, end)
    knowledge = {}
    for key, blocks in gaps.items():
        yes = unknown = 0
        for gap in blocks:
            known, pending = gap.partial(observed[key], visible)
            yes |= known
            unknown |= pending
        knowledge[key] = yes, unknown
    result = []
    for _, _, _, key, lo, hi, latest, _ in reqs:
        hit = determine(*knowledge[key], lo, hi, latest)
        result.append(tuple(positions(hit)))
    return result


def build(s, reqs, samples, *, first=True):
    source = s.sources["ordinary"]
    ids = sorted({r[0] for r in reqs} | set(samples))
    issued = s.catalogues["ordinary"].prove(ids)
    n, views, pins, windows = _basis(source, reqs, samples, issued)
    paths = ([_dated_directory(s.ordinary, i, windows) for i in samples] if first else
             [headers.make(s.ordinary.native[i], windows, views[i].size) for i in samples])
    gaps = _gaps(n, samples, views, windows, paths, first)
    truth = occurrences(s.labels[:n], windows)
    spans = required_prefixes(gaps, truth, windows, (0,))
    end = spans[0][1] if spans else 0
    answers = _answered(reqs, gaps, truth, end)
    extra = sorted({p for group in answers for p in group if p >= end})
    opened = [*range(end), *extra]
    siblings = bytearray()
    raw._raw_packet(s.tree.at(n), raw._params(n, pins), opened, pins, siblings)
    return [b"SCheads1" if first else b"SClasts1", list(samples), issued, paths, list(s.raw[:end]),
            [s.raw[p] for p in extra], bytes(siblings)]


def read(source, reqs, body, trust, reader, wasm, *, samples=None):
    require(type(body) is list and len(body) == 7 and body[0] in (b"SCheads1", b"SClasts1"),
            "incorrect semantic head packet")
    _, ids, issued, paths, prefix, additional, proof = body
    require(type(ids) is list and (samples is None or ids == list(samples)), "unapproved semantic sample selection")
    n, views, pins, windows = _basis(source, reqs, ids, issued)
    require(type(paths) is list and len(paths) == len(ids) and type(prefix) is list and len(prefix) <= n
            and type(additional) is list and all(type(p) is bytes for p in [*prefix, *additional]),
            "invalid semantic observation rows")
    gaps = _gaps(n, ids, views, windows, paths, body[0] == b"SCheads1")
    labels = []
    if prefix:
        require(sha256(Path(wasm).read_bytes()).digest() == trust.policy, "wrong executable mapper")
        with policy(reader, wasm, trust.policy) as project:
            # One persistent original instance from public genesis.
            for i in range(0, len(prefix), 256):
                rows = prefix[i:i + 256]
                names = project(rows)
                require(len(names) == len(rows), "short original mapper output")
                labels.extend(names)
    answers = _answered(reqs, gaps, occurrences(labels, windows), len(prefix))
    extra = sorted({p for group in answers for p in group if p >= len(prefix)})
    require(len(extra) == len(additional), "missing or excess results outside executed prefix")
    bodies = dict(enumerate(prefix))
    bodies.update(zip(extra, additional, strict=True))
    r = Reader(proof)
    leaves = {p: TreeHash.leaf(v) for p, v in bodies.items()}
    joins = raw._read_raw(n, raw._params(n, pins), sorted(bodies), pins, leaves, r)
    r.done()
    results = tuple(tuple((p, bodies[p]) for p in group) for group in answers)
    return results, dict(replayed=len(prefix), extra_raw=len(extra), distinct_raw=len(bodies), raw_multiproof=len(proof),
                         raw_joins=joins, raw_bytes=sum(map(len, bodies.values())), issue_opening=len(issued),
                         directory_openings=sum(map(len, paths)), old_raw_pins=len(pins),
                         issued_views=len(views), returned=sum(map(len, results)))


def cold(trust, image, host, notes, reqs, body, reader, wasm, *, samples=None):
    tag, certificate, signed, payload = body
    require(tag == b"SCcold01" and type(certificate) is bytes and type(signed) is bytes,
            "missing original issuer proof")
    with TemporaryDirectory() as folder:
        path = Path(folder) / "BI.receipt"
        path.write_bytes(certificate)
        source = binary.verify_source(trust, image, [path], host, caps.decode(signed), notes)
    return read(source, reqs, payload, trust, reader, wasm, samples=samples)
