"""Parallel partial-memory groups sharing page bodies by version or by exact byte content."""

from contextlib import contextmanager, ExitStack
from dataclasses import asdict
from hashlib import sha256
import json
from os import pread
from struct import pack
import subprocess

from packed_digit_runs import require
from scoped_many_pages import ManyWork, merge_many, verify_many
from scoped_page_contract import Work
from scoped_parallel_partition import partition, raw_version_keys
from scoped_vm_service import Frame, Ports
import scoped_vm_wire as wire
from vindex_history import digest


def longest_groups(rows, cycles, max_cycles, max_pages):
    cuts, footprint, used = [], set(), 0
    for i, (entry, amount) in enumerate(zip(rows, cycles, strict=True)):
        pages = {p for p, _, _ in entry}
        require(amount <= max_cycles and len(pages) <= max_pages, "oversized native segment")
        if used + amount > max_cycles or len(footprint | pages) > max_pages:
            cuts.append(i)
            footprint.clear()
            used = 0
        footprint.update(pages)
        used += amount
    return tuple(cuts + [len(rows)])


def load_rows(path):
    with path.open() as stream:
        return [[(p, bytes.fromhex(x), bytes.fromhex(y)) for p, x, y in json.loads(line)] for line in stream]


def id_bytes(count):
    return ((count - 1).bit_length() + 7) // 8


def allocations(rows, cycles, max_cycles, max_pages):
    plan = partition(rows, cycles, max_cycles=max_cycles, max_pages=max_pages, page_bytes=wire.PAGE_BYTES)
    return {"planned": plan.cuts, "greedy": longest_groups(rows, cycles, max_cycles, max_pages),
            "singleton": tuple(range(1, len(rows)+1)), "whole": (len(rows),)}, plan


def common_wire(flat):
    with flat.open("rb") as f:
        require(wire.take(f, 8) == wire.FLAT, "missing native frame header")
        start = f.tell()
        count = wire.number(f)
        wire.take(f, 32)
        wire.read_field(f, 1024)
        wire.take(f, 32*wire.number(f))
        end = f.tell()
        f.seek(start)
        return count, wire.take(f, end-start)


def prepare(out, legacy, profile, po2, max_cycles, max_pages, *, requested_cuts=None):
    rows = load_rows(out / "leaf-rows.jsonl")
    native = json.loads((legacy / "segments.json").read_bytes())
    cycles = [s["cycles"] + s["paging"] for s in native]
    count, common = common_wire(out / "flat.rv")
    require(count == len(rows) == len(cycles), "incomplete original group")
    if requested_cuts is None:
        schedules, plan = allocations(rows, cycles, max_cycles, max_pages)
    else:
        schedules, plan = {"priced": tuple(requested_cuts)}, None
    suite = wire.scope_domain(profile, po2)
    built = {}
    for label, cuts in schedules.items():
        if cuts in built:
            # All proof bytes, including the true group witness, coincide for identical partitions.
            import os
            for kind in ("version", "content"):
                dst = out / f"{label}-{kind}.rv"
                if dst.exists():
                    dst.unlink()
                os.link(out / f"{built[cuts]}-{kind}.rv", dst)
            continue
        versions = raw_version_keys(rows, cuts)
        tables = {kind: {} for kind in ("version", "content")}
        bodies = {kind: [] for kind in tables}
        refs = {kind: [] for kind in tables}
        groups, ports = [], []
        first = 0
        for end, keys in zip(cuts, versions, strict=True):
            initial, values, records = {}, {}, []
            for i in range(first, end):
                raw = (out / "parts" / f"{i}.scope").read_bytes()
                meta, pages, data = wire.unpack_scope(raw)
                records.append(meta + wire.field(data))
                require([p for p, _ in pages] == [p for p, _, _ in rows[i]],
                        "different original segment pages")
                for (p, page), (_, old, new) in zip(pages, rows[i], strict=True):
                    initial.setdefault(p, page)
                    if p in values:
                        require(values[p][1] == old, "inconsistent local write version")
                    values[p] = (values[p][0] if p in values else old, new)
            require(tuple(p for p, _ in keys) == tuple(sorted(initial)), "different initial resource addresses")
            ports.append(records)
            if len(cuts) > 1:
                groups.append(suite.build([(p, *values[p]) for p, _ in keys]))
            for kind in tables:
                addresses = []
                for p, birth in keys:
                    body = initial[p]
                    key = (p, birth) if kind == "version" else body
                    if key not in tables[kind]:
                        tables[kind][key] = len(bodies[kind])
                        bodies[kind].append(body)
                    identifier = tables[kind][key]
                    require(bodies[kind][identifier] == body, "one saved version has incompatible page bodies")
                    addresses.append((p, identifier))
                refs[kind].append(addresses)
            first = end
        extra = b""
        if len(cuts) > 1:
            root, proof = merge_many(suite, groups)
            packed = wire.BytesIO()
            wire.emit_rows(packed, suite.entries(root))
            extra = wire.field(proof) + packed.getvalue()
        if label == "planned":
            require((len(bodies["version"]) - plan.initial_pages)*wire.PAGE_BYTES == plan.paid_bytes,
                    "stored version bodies differ from the optimized objective")
        for kind, dictionary in bodies.items():
            width = id_bytes(len(dictionary))
            with (out / f"{label}-{kind}.rv").open("wb") as stream:
                stream.write(b"RVgroups" + common + pack(">II", len(cuts), len(dictionary)))
                for body in dictionary:
                    stream.write(body)
                for sequence, entering in zip(ports, refs[kind], strict=True):
                    stream.write(pack(">II", len(sequence), len(entering)))
                    for p, identifier in entering:
                        stream.write(pack(">I", p) + identifier.to_bytes(width, "big"))
                    for data in sequence:
                        stream.write(data)
                stream.write(extra)
        built[cuts] = label
    manifest = out / "partitions.json"
    if plan is None:
        catalog = json.loads(manifest.read_bytes())
        require(catalog["max_cycles"] == max_cycles and catalog["max_pages"] == max_pages,
                "requested partition uses different worker constraints")
        catalog["cuts"].update(schedules)
    else:
        catalog = dict(max_cycles=max_cycles, max_pages=max_pages, plan=asdict(plan), cuts=schedules)
    manifest.write_text(json.dumps(catalog, indent=2) + "\n")


class Reader:
    """Use fixed-width random reads in the external page dictionary. Keep each active group in RAM."""
    def __init__(self, packet, path, po2):
        self.packet, self.path, self.po2 = packet, path, po2
        require(wire.take(packet, 8) == b"RVgroups", "wrong grouped computation codec")
        self.count = wire.number(packet)
        self.post = wire.take(packet, 32)
        self.journal = wire.read_field(packet, 1024)
        n = wire.number(packet)
        require(0 < self.count <= path.stat().st_size // 4 and n <= wire.PAGES, "impossible frame counts")
        self.siblings = [wire.take(packet, 32) for _ in range(n)]
        self.groups, self.dictionary = wire.number(packet), wire.number(packet)
        require(0 < self.groups <= self.count and 0 < self.dictionary <= path.stat().st_size // wire.PAGE_BYTES,
                "impossible grouped dictionary extent")
        self.start = packet.tell()
        self.width = id_bytes(self.dictionary)
        self.next = self.processed = self.requests = 0
        packet.seek(self.dictionary*wire.PAGE_BYTES, 1)

    def group(self):
        n, d = wire.number(self.packet), wire.number(self.packet)
        require(0 < n <= self.count - self.processed and 0 < d <= wire.PAGES, "invalid worker extent")
        raw = bytearray(b"RVgroup1" + pack(">II", n, d))
        previous = -1
        for _ in range(d):
            page = wire.number(self.packet)
            index = wire.number(self.packet, self.width)
            require(previous < page < wire.PAGES and index < self.dictionary and index <= self.next,
                    "unordered page or unknown initial body")
            self.next += index == self.next
            previous = page
            body = pread(self.packet.fileno(), wire.PAGE_BYTES, self.start + index*wire.PAGE_BYTES)
            require(len(body) == wire.PAGE_BYTES, "truncated group memory")
            raw.extend(pack(">I", page))
            raw.extend(body)
        for _ in range(n):
            raw.extend(wire.take(self.packet, wire.SEGMENT.size))
            raw.extend(wire.field(wire.read_field(self.packet, (1 << self.po2)*(wire.PAGE_BYTES+2048))))
        self.requests += d
        self.processed += n
        return bytes(raw), n, d

    def footer(self):
        require(self.processed == self.count and self.next == self.dictionary, "unused groups or dictionary bodies")
        start = self.packet.tell()
        data = self.packet.read()
        require(start + len(data) == self.path.stat().st_size, "truncated merge evidence")
        return data


@contextmanager
def reader(path, po2):
    with path.open("rb") as packet:
        yield Reader(packet, path, po2)


def verified_group(host, profile, po2, raw, count, ports):
    response = subprocess.run([host, "scope-group", profile.path, str(po2)], input=raw, capture_output=True)
    require(response.returncode == 0, "invalid conditional group execution")
    lines = response.stdout.splitlines()
    require(len(lines) == count + 1, "invalid conditional transcript extent")
    work = 0
    for line in lines[:-1]:
        info = json.loads(line)
        require(info["profile"] == profile.abi.hex() and info["image"] == profile.proof_image.hex()
                and info["po2"] == po2, "different conditional VM")
        ports.advance(info)
        work += info["cycles"] + info["paging"]
    final = json.loads(lines[-1])
    require(final["segments"] == count and final["anchor"] is None, "expected a partial group statement")
    rows = [(p, bytes.fromhex(x), bytes.fromhex(y)) for p, x, y in final["rows"]]
    require(rows and all(0 <= p < wire.PAGES and digest(x) and digest(y) for p, x, y in rows)
            and all(a[0]<b[0] for a,b in zip(rows,rows[1:])), "invalid group footprint")
    return rows, work


def verify(path, profile, po2, pre, expected_exit, host, max_cycles=None, max_pages=None, *,
           attachment=None, fragment_closure=False, streaming_host=None):
    """Cold verifier for a single supplied dictionary packet and one pinned original pre-state."""
    suite = wire.scope_domain(profile, po2)
    ports, roots = Ports(), []
    peak_pages = peak_cycles = 0
    leaf_work, boundary_work, joins = Work(), Work(), ManyWork()
    require(sha256(profile.path.read_bytes()).digest() == profile.abi, "changed trusted VM profile")
    with reader(path, po2) as a:
        for _ in range(a.groups):
            payload, n, d = a.group()
            rows, consumed = verified_group(host, profile, po2, payload, n, ports)
            require(len(rows) == d, "worker used a different scope")
            peak_pages, peak_cycles = max(peak_pages,d), max(peak_cycles,consumed)
            if a.groups > 1:
                roots.append(suite.build(rows, work=leaf_work).summary)
                rows = ()
        extra = a.footer()
        siblings = a.siblings
        wire_bytes = path.stat().st_size
        if attachment is not None:
            from scoped_vm_absolute import Frontier
            footer, sidecar = attachment
            require(not extra and not siblings, "duplicate outer memory evidence")
            if streaming_host is None:
                extra = footer.read_bytes()
                with sidecar.open("rb") as stream:
                    opening = Frontier(stream, 1)
                    expected, siblings = opening.next()
                    opening.finish()
                require(expected == pre, "different starting image in compressed native closure")
            wire_bytes += footer.stat().st_size + sidecar.stat().st_size
        residual = {}
        if streaming_host is not None:
            import scoped_vm_stream_anchor as streamed
            require(attachment is not None and fragment_closure, "streamed attachment needs partial fragment evidence")
            anchored, residual = streamed.attach(suite, roots, rows, footer, sidecar, pre, a.post,
                                                  joins, boundary_work, streaming_host)
        elif a.groups > 1 and fragment_closure:
            import scoped_vm_fragment_closure as fragments
            rows, residual = fragments.verify(suite, roots, extra, joins, boundary_work)
        elif a.groups > 1:
            stream = wire.BytesIO(extra)
            proof = wire.read_field(stream, len(extra))
            combined = verify_many(suite, roots, proof, work=joins)
            rows = wire.read_rows(stream)
            require(not stream.read(1) and suite.build(rows, work=boundary_work).summary == combined,
                    "different final joined memory disclosure")
        else:
            require(not extra, "extra evidence beyond a directly executed single footprint")
        if streaming_host is None:
            anchored = wire.attach(host, pre, a.post, rows, siblings)
        require((max_cycles is None or peak_cycles <= max_cycles) and (max_pages is None or peak_pages <= max_pages),
                "verified individual worker exceeded its resource budget")
        costs = dict(ports.counts(), wire_bytes=wire_bytes, dictionary=a.dictionary,
                     group_initial_page_reads=a.requests, groups=a.groups, peak_pages=peak_pages,
                     peak_cycles=peak_cycles, anchor=anchored,
                     ending_disclosure_and_stitch_bytes=attachment[0].stat().st_size if attachment else len(extra),
                     leaf_work=asdict(leaf_work),
                     join_work=asdict(joins), disclosure_work=asdict(boundary_work), **residual)
        return Frame(ports.finish(pre, a.post, expected_exit, a.journal), a.journal, costs)


def verify_pair(out, label, profile, po2, pre, expected_exit, host, max_cycles, max_pages, *,
                pooled=False, fragment_closure=False, streaming_host=None):
    require(not fragment_closure or pooled, "fragment closure requires its detached attachment")
    prefix = "anchored-" if pooled else ""
    paths = [out / f"{prefix}{label}-{kind}.rv" for kind in ("version", "content")]
    kind = "fragments" if fragment_closure else "conditional"
    closure = (out / f"{kind}-{label}.closure", out / "anchored-whole.refs") if pooled else None
    bounded = label != "whole"
    actual = verify(paths[1], profile, po2, pre, expected_exit, host,
                    max_cycles if bounded else None, max_pages if bounded else None,
                    attachment=closure, fragment_closure=fragment_closure, streaming_host=streaming_host)
    # This additional audit proves the second file has the same native execution and join evidence.
    with ExitStack() as stack:
        a, b = [stack.enter_context(reader(path, po2)) for path in paths]
        def header(r):
            return r.count, r.post, r.journal, r.siblings, r.groups
        require(header(a) == header(b), "different original computation under two encodings")
        for _ in range(a.groups):
            require(a.group() == b.group(), "page sharing changed a native worker input")
        require(a.footer() == b.footer(), "different detached join evidence")
        sizes = [path.stat().st_size for path in paths]
        require(sizes[0] - sizes[1] == wire.PAGE_BYTES*(a.dictionary-b.dictionary) +
                a.requests*(a.width-b.width), "body-sharing byte counts do not match the original files")
        version_wire_bytes = sizes[0]+sum(p.stat().st_size for p in closure) if closure else sizes[0]
        costs = dict(actual.costs, version_wire_bytes=version_wire_bytes, content_dictionary=b.dictionary,
                     version_dictionary=a.dictionary,
                     fits_budget=actual.costs["peak_cycles"] <= max_cycles and actual.costs["peak_pages"] <= max_pages)
        return Frame(actual.statement, actual.journal, costs)
