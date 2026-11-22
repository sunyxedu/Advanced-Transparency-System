"""Independently anchor each bounded worker at its actual full RV states, sharing all page bodies."""

from contextlib import ExitStack
import json
from struct import pack
import subprocess

from packed_digit_runs import require
from scoped_vm_absolute import Frontier, write_sidecar
from scoped_vm_groups import reader, verified_group
from scoped_vm_service import Frame, Ports, original_parts
import scoped_vm_wire as wire


def copy_bytes(source, target, start, stop):
    source.seek(start)
    while start < stop:
        amount = min(1 << 20, stop - start)
        target.write(wire.take(source, amount))
        start += amount


def make_inputs(original, output, closure, po2):
    with reader(original, po2) as a, output.open("wb") as target:
        target.write(b"RVgroups" + pack(">I", a.count) + a.post + wire.field(a.journal) + pack(">I", 0))
        # The rest of the worker headers, dictionary and original inputs are exported unchanged.
        start = a.start - 8
        cuts = []
        for _ in range(a.groups):
            a.group()
            cuts.append(a.processed)
        stop = a.packet.tell()
        extra = a.footer()
        copy_bytes(a.packet, target, start, stop)
        if closure.exists():
            require(closure.read_bytes() == extra, "different shared conditional closure")
        else:
            closure.write_bytes(extra)
        return tuple(cuts)


def prepare(out, legacy, po2, host, *, labels=("whole", "planned", "greedy", "singleton")):
    sources = original_parts(legacy)
    saved = {}
    for label in labels:
        cuts = None
        for sharing in ("content", "version"):
            original = out / f"{label}-{sharing}.rv"
            output = out / f"anchored-{label}-{sharing}.rv"
            current = make_inputs(original, output, out / f"conditional-{label}.closure", po2)
            require(cuts is None or cuts == current, "different boundaries for two page dictionaries")
            cuts = current
        sidecar = out / f"anchored-{label}.refs"
        if cuts in saved:
            sidecar.write_bytes(saved[cuts].read_bytes())
        elif len(cuts) == len(sources):
            sidecar.write_bytes((out / "absolute-native.refs").read_bytes())
        else:
            boundaries, first = [], 0
            for end in cuts:
                paths = sources[first:end]
                request = json.dumps([str(p) for p in paths]).encode()
                answer = subprocess.run([host, "scope-anchor-build"], input=request, capture_output=True, check=True)
                with paths[0].open("rb") as initial:
                    root = wire.take(initial, 32)
                boundaries.append((root, [bytes.fromhex(v) for v in json.loads(answer.stdout)]))
                first = end
            write_sidecar(sidecar, boundaries)
        saved[cuts] = sidecar


def verify(path, sidecar, profile, po2, expected, exit_code, host, max_cycles=None, max_pages=None):
    ports = Ports()
    peaks = [0, 0]
    anchor = {k: 0 for k in ("pages", "siblings", "changed_pages", "old_forks", "changed_forks")}
    with reader(path, po2) as a, sidecar.open("rb") as stream:
        require(not a.siblings, "redundant outer attachment")
        frontier = Frontier(stream, a.groups)
        pre, outside = frontier.next()
        require(pre == expected, "wrong initial full machine state")
        for j in range(a.groups):
            payload, n, d = a.group()
            rows, cycles = verified_group(host, profile, po2, payload, n, ports)
            require(len(rows) == d, "unused worker inputs")
            peaks[0] = max(peaks[0], d)
            peaks[1] = max(peaks[1], cycles)
            post, upcoming = frontier.next() if j+1 < a.groups else (a.post, None)
            stats = wire.attach(host, pre, post, rows, outside)
            for k, value in stats.items():
                anchor[k] += value
            pre, outside = post, upcoming
        frontier.finish()
        require(not a.footer() and (max_pages is None or peaks[0] <= max_pages)
                and (max_cycles is None or peaks[1] <= max_cycles), "extra data or oversized absolute group")
        costs = dict(ports.counts(), wire_bytes=path.stat().st_size+sidecar.stat().st_size,
                     dictionary=a.dictionary, groups=a.groups, peak_pages=peaks[0], peak_cycles=peaks[1],
                     group_initial_page_reads=a.requests, actual_native_boundaries=anchor,
                     unique_native_siblings=frontier.count, native_reference_bytes=sidecar.stat().st_size)
        return Frame(ports.finish(expected, a.post, exit_code, a.journal), a.journal, costs)


def verify_pair(out, label, profile, po2, pre, exit_code, host, max_cycles, max_pages):
    paths = [out / f"anchored-{label}-{kind}.rv" for kind in ("version", "content")]
    sidecar = out / f"anchored-{label}.refs"
    bounded = label != "whole"
    actual = verify(paths[1], sidecar, profile, po2, pre, exit_code, host,
                    max_cycles if bounded else None, max_pages if bounded else None)
    with ExitStack() as stack:
        a, b = [stack.enter_context(reader(p, po2)) for p in paths]
        require((a.count,a.post,a.journal,a.groups,a.siblings) == (b.count,b.post,b.journal,b.groups,b.siblings),
                "different absolute group headers")
        for _ in range(a.groups):
            require(a.group() == b.group(), "different absolute worker under two dictionary encodings")
        require(a.footer() == b.footer() == b"", "unused absolute worker data")
    costs = dict(actual.costs, version_wire_bytes=paths[0].stat().st_size + sidecar.stat().st_size,
                 fits_budget=actual.costs["peak_cycles"] <= max_cycles and actual.costs["peak_pages"] <= max_pages)
    return Frame(actual.statement, actual.journal, costs)
