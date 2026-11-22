"""Absolute native segment proofs with the same shared page-body table as singleton partial workers."""

from contextlib import ExitStack
from io import BytesIO
from os import fstat, pread
from struct import pack

from packed_digit_runs import require
from scoped_vm_groups import id_bytes, reader
from scoped_vm_service import Frame, Ports, original_parts
import scoped_vm_wire as wire


def native_siblings(packet, page_count):
    offset = 32 + wire.SEGMENT.size
    count = int.from_bytes(packet[offset:offset+8], "little")
    require(count == page_count, "wrong original absolute footprint")
    offset += 8 + (12 + wire.PAGE_BYTES)*count
    length = int.from_bytes(packet[offset:offset+8], "little")
    stop = offset + 8 + 32*length
    require(stop+8 <= len(packet), "truncated original absolute siblings")
    return [packet[i:i+32] for i in range(offset+8, stop, 32)]


def absolute_packet(group, root, outside):
    """Restore the existing Rust fixed-endian Burst from one group's actual input."""
    source = BytesIO(group)
    require(wire.take(source, 8) == b"RVgroup1" and wire.number(source) == 1, "expected an independent original segment")
    count = wire.number(source)
    pages = bytearray(pack("<Q", count))
    for _ in range(count):
        pages.extend(pack("<IQ", wire.number(source), wire.PAGE_BYTES))
        pages.extend(wire.take(source, wire.PAGE_BYTES))
    meta, data = wire.take(source, wire.SEGMENT.size), wire.read_field(source, len(group))
    require(not source.read(1), "unexpected original group data")
    return (root + meta + pages + pack("<Q", len(outside)) + b"".join(outside) +
            pack("<Q", len(data)) + data)


def write_sidecar(path, boundaries):
    table = {}
    occurrences = 0
    for _, values in boundaries:
        for digest in values:
            if digest not in table:
                table[digest] = len(table)
        occurrences += len(values)
    width = id_bytes(len(table)) if table else 0
    pooled = bool(table) and 4+32*len(table)+width*occurrences < 32*occurrences
    with path.open("wb") as stream:
        stream.write(b"RVoldfr1" + pack(">IB", len(boundaries), pooled))
        if pooled:
            stream.write(pack(">I", len(table)))
            for digest in table:
                stream.write(digest)
        for root, values in boundaries:
            stream.write(root + pack(">I", len(values)))
            if pooled:
                stream.write(b"".join(table[digest].to_bytes(width, "big") for digest in values))
            else:
                stream.write(b"".join(values))


def prepare(out, native_folder, po2):
    files = original_parts(native_folder)
    for sharing in ("version", "content"):
        old = out / f"singleton-{sharing}.rv"
        with reader(old, po2) as archive, (out / f"absolute-{sharing}.rv").open("wb") as target:
            # Omit the partial-map closure and whole-release multiproof. Every native segment opens its own image.
            target.write(b"RVgroups" + pack(">I", archive.count) + archive.post + wire.field(archive.journal)
                         + pack(">III", 0, archive.groups, archive.dictionary))
            data = archive.packet
            data.seek(archive.start)
            remaining = archive.dictionary * wire.PAGE_BYTES
            while remaining:
                part = wire.take(data, min(remaining, 1 << 20))
                target.write(part)
                remaining -= len(part)
            require(len(files) == archive.groups == archive.count, "incomplete original singleton partition")
            boundaries = []
            for file in files:
                position = data.tell()
                group, _, page_count = archive.group()
                end = data.tell()
                data.seek(position)
                target.write(wire.take(data, end-position))
                captured = file.read_bytes()
                root, outside = captured[:32], native_siblings(captured, page_count)
                require(absolute_packet(group, root, outside) == captured, "page dictionary altered an original SDK proof")
                boundaries.append((root, outside))
            if sharing == "version":
                write_sidecar(out / "absolute-native.refs", boundaries)


class Frontier:
    def __init__(self, stream, expected):
        require(wire.take(stream, 8) == b"RVoldfr1" and wire.number(stream) == expected, "wrong native frontier file")
        pooled = wire.number(stream, 1)
        require(pooled <= 1, "unknown native frontier codec")
        self.count = 0
        self.start = 0
        if pooled:
            count = wire.number(stream)
            require(0 < count <= min(wire.PAGES*expected, (fstat(stream.fileno()).st_size-stream.tell())//32),
                    "invalid native digest table")
            self.count, self.start = count, stream.tell()
            stream.seek(32*count, 1)
        self.stream, self.width = stream, id_bytes(self.count) if self.count else 0
        self.used = 0

    def begin(self):
        pre, count = wire.take(self.stream, 32), wire.number(self.stream)
        require(count <= wire.PAGES, "oversized original frontier")
        if not self.count:
            return pre, (wire.take(self.stream,32) for _ in range(count))
        def values():
            for _ in range(count):
                index = wire.number(self.stream, self.width)
                require(index < self.count and index <= self.used, "invalid native frontier reference")
                self.used += index == self.used
                value = pread(self.stream.fileno(), 32, self.start+32*index)
                require(len(value) == 32, "truncated shared SDK subtree")
                yield value
        return pre, values()

    def next(self):
        pre, values = self.begin()
        return pre, list(values)

    def finish(self):
        require(self.used == self.count and not self.stream.read(1), "unused native frontier entries")


def verify(path, sidecar, po2, pre, expected_exit, check):
    ports, current = Ports(), pre
    siblings = before_forks = after_forks = changed = 0
    peak_pages = peak_cycles = 0
    with reader(path, po2) as archive, sidecar.open("rb") as stream:
        require(not archive.siblings and archive.groups == archive.count, "expected only absolute leaf openings")
        native = Frontier(stream, archive.groups)
        for _ in range(archive.groups):
            body, n, _ = archive.group()
            old, outside = native.next()
            require(n == 1 and old == current, "unlinked native segment")
            info = check(absolute_packet(body, old, outside))
            require(info["pre"] == old.hex(), "different verified segment start")
            current = bytes.fromhex(info["post"])
            ports.advance(info)
            siblings += info["siblings"]
            before_forks += info["siblings"]+info["pages"]-1
            after_forks += info["changed_forks"]
            changed += info["changed_pages"]
            peak_pages = max(peak_pages, info["pages"])
            peak_cycles = max(peak_cycles, info["cycles"] + info["paging"])
        native.finish()
        require(not archive.footer() and current == archive.post, "different final absolute memory")
        costs = dict(ports.counts(), wire_bytes=path.stat().st_size + sidecar.stat().st_size,
                     dictionary=archive.dictionary, page_refs=archive.requests, native_reference_bytes=sidecar.stat().st_size,
                     unique_native_siblings=native.count, sibling_uses=siblings, old_forks=before_forks,
                     changed_forks=after_forks, changed_pages=changed, peak_pages=peak_pages, peak_cycles=peak_cycles,
                     groups=ports.segments)
        return Frame(ports.finish(pre, current, expected_exit, archive.journal), archive.journal, costs)


def verify_pair(out, po2, pre, expected_exit, check, max_cycles, max_pages):
    paths = [out / f"absolute-{name}.rv" for name in ("version", "content")]
    sidecar = out / "absolute-native.refs"
    actual = verify(paths[1], sidecar, po2, pre, expected_exit, check)
    with ExitStack() as stack:
        a,b = [stack.enter_context(reader(path, po2)) for path in paths]
        require((a.post,a.count,a.groups,a.siblings,a.journal) == (b.post,b.count,b.groups,b.siblings,b.journal),
                "different independent segment headers")
        for _ in range(a.groups):
            require(a.group() == b.group(), "different native segment bytes under shared page dictionaries")
        require(a.footer() == b.footer() == b"", "extra native segment material")
    fits = actual.costs["peak_pages"] <= max_pages and actual.costs["peak_cycles"] <= max_cycles
    costs = dict(actual.costs, version_wire_bytes=paths[0].stat().st_size + sidecar.stat().st_size, fits_budget=fits)
    return Frame(actual.statement, actual.journal, costs)
