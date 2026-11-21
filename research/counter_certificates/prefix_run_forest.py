"""Arbitrary-prefix agreement for historical paced RSA row roots using certified interval support."""

from struct import pack

import delayed_run_schedule as geometry
import external_prefix_caps as caps
import paced_row_forest as paced
from packed_digit_runs import require
import signed_run_support as support
from vindex_history import digest, uint

Pin, advance, read = paced.Pin, paced.advance, paced.read


class CertifiedJob:
    def __init__(self, cache, certificate):
        self.cache, self.certificate = cache, certificate
        self.width = cache.width

    @property
    def done(self):
        return self.certificate.receipt is not None

    def step(self):
        if self.cache.done:
            self.certificate.step()
        else:
            self.cache.step()

    def opening(self, index):
        require(self.done, "unfinished supported row")
        return self.cache.opening(index)


class Profile(paced.Profile):
    def __init__(self, backend, context, horizon, *, support_bits=128, arities=None, max_digit_bits=None):
        require(isinstance(backend, support.SignedVector) and type(support_bits) is int and 64 <= support_bits <= 512,
                "prefix support requires the signed group and its pinned challenge profile")
        self.support_bits = support_bits
        domain = caps.hashed(b"PS-suite1", context, pack(">H", support_bits))
        super().__init__(backend, domain, horizon, arities=arities, max_digit_bits=max_digit_bits)

    def make_job(self, rank, group, start, width, get_value):
        cache = super().make_job(rank, group, start, width, get_value)
        cert = support.SupportJob(self, rank, group, start, width, get_value)
        return CertifiedJob(cache, cert)

    def check_group(self, *args):
        check_group(self, *args)


def cover(count, degree):
    start = 0
    while start < count:
        span = geometry.locate(count, degree, start)
        require(span.start == start, "invalid live cover")
        yield span
        start += span.width


def suffix(start, stop):
    while start < stop:
        width = 1 << ((stop-start).bit_length()-1)
        if start:
            width = min(width, start & -start)
        yield geometry.Span(start, width.bit_length()-1)
        start += width


class Archive(paced.Archive):
    def heads(self, n):
        p = self.p
        return [p.backend.wire(self.history[r][n//p.clocks[r].m].c) if digit else p.one
                for r,digit in enumerate(p.digits(n))]

    def elements(self, rank, base, count):
        header = self.history[rank-1][base+count]
        values = []
        for span in cover(count, self.p.degree(rank)):
            item, _ = header.cell(span.slot)
            require(item is not None and item.span == span, "missing historical run")
            values.append(self.p.backend.wire(item.c))
        return values

    def supported(self, rank, base, span):
        p = self.p
        if not span.height:
            value = self.children[rank-1][base+span.start]
            c = p.backend.change(p.degree(rank), 1, [(span.start, int.from_bytes(value, "big"))])
            return p.backend.wire(c), [value]
        job = self.jobs[rank-1][base+span.start, span.height]
        require(job.done, "missing prepared range support")
        cert = job.certificate
        return p.backend.wire(cert.c), list(cert.receipt)

    def group_packet(self, target, rank, base, prior, later):
        p = self.p
        before, after = self.elements(rank, base, prior), target.elements(rank, base, later)
        old_support = []
        for span, expected in zip(cover(prior, p.degree(rank)), before, strict=True):
            c, items = self.supported(rank, base, span)
            require(c == expected, "cached support does not match the old run")
            old_support.append(items)
        boundary = geometry.locate(later, p.degree(rank), prior-1)
        extra = [list(target.supported(rank, base, s)) for s in suffix(prior, boundary.start+boundary.width)]
        return [before, after, old_support, extra]

    def consistency(self, m, n, *, later_archive=None):
        target = self if later_archive is None else later_archive
        require(self.p.context == target.p.context and uint(m) and uint(n) and m <= n and
                m < len(self.cuts) and n < len(target.cuts), "unretained or incompatible prefix pair")
        if not m or m == n:
            return caps.encode([])
        p = self.p
        old_digits = p.digits(m)
        groups = []
        for rank, base, later, _, _ in paced.path(p, n, m-1):
            prior = old_digits[rank-1] if rank <= len(old_digits) else 0
            if not prior or prior == later:
                continue
            groups.append(self.group_packet(target, rank, base, prior, later))
        return caps.encode([self.heads(m), target.heads(n), target.opening(n, m-1), groups])


def checked_heads(p, cp, heads):
    digits = p.digits(cp.count)
    require(type(heads) is list and len(heads) == len(digits), "invalid outer prefix vector")
    names = []
    for rank,(digit,wire) in enumerate(zip(digits, heads, strict=True), 1):
        c = p.backend.unit(wire)
        base = cp.count // p.clocks[rank-1].m - digit
        names.append(p.head(rank, base, digit, c))
    require(p.pin(cp.count, p.fold(names, p.end)) == cp, "different original prefix head")
    return digits


def checked_cover(p, rank, base, count, header, values):
    clock, be = p.clocks[rank-1], p.backend
    require(type(values) is list, "invalid run vector")
    spans = list(cover(count, clock.b))
    require(len(values) == len(spans), "wrong live interval count")
    components = []
    deltas = []
    for span, wire in zip(spans, values, strict=True):
        c = be.unit(wire)
        deltas.append((span.slot, be.difference(paced.ZERO,p.record(rank,base,span,c))))
        components.append((span, c))
    require(be.wire(be.change(clock.header_size, be.empty_commitment, deltas)) == header, "different live run header")
    return components


def check_group(p, rank, base, prior, later, old_header, new_header, entry):
    require(type(entry) is list and len(entry) == 4 and all(type(v) is list for v in entry), "bad group prefix")
    before, after, receipts, extra = entry
    old = checked_cover(p, rank, base, prior, old_header, before)
    new = checked_cover(p, rank, base, later, new_header, after)
    require(len(receipts) == len(old), "wrong number of old support certificates")
    for (span,_), c, receipt in zip(old, before, receipts, strict=True):
        support.check(p, rank, base, span, c, receipt)
    i = used = 0
    be = p.backend
    for span, commitment in new:
        if span.start >= prior:
            break
        end, at, combined = span.start+span.width, span.start, 1
        while at < min(prior, end):
            part, c = old[i]
            require(part.start == at and at+part.width <= end, "old group does not refine new group")
            combined = combined*c % be.modulus
            at += part.width
            i += 1
        for part in suffix(at, end):
            require(used < len(extra) and type(extra[used]) is list and len(extra[used]) == 2, "missing suffix factor")
            wire, receipt = extra[used]
            support.check(p, rank, base, part, wire, receipt)
            combined = combined*be.unit(wire) % be.modulus
            used += 1
        require(be.normalize(combined) == commitment, "new run does not preserve old values")
    require(i == len(old) and used == len(extra), "extra prefix factors")


def check_consistency(p, old, new, packet):
    require(isinstance(old, Pin) and isinstance(new, Pin) and uint(old.count) and uint(new.count) and
            old.count <= new.count <= p.horizon and digest(old.root) and digest(new.root), "invalid prefix endpoints")
    data = caps.decode(packet)
    if not old.count or old.count == new.count:
        require(data == [] and (old.count > 0 or old == p.pin(0, p.end)) and
                (old.count != new.count or old == new), "incorrect direct prefix")
        return
    require(type(data) is list and len(data) == 4 and type(data[3]) is list, "bad nonadjacent prefix")
    old_heads, new_heads, boundary, groups = data
    old_digits = checked_heads(p, old, old_heads)
    checked_heads(p, new, new_heads)
    levels = paced.path(p, new.count, old.count-1)
    read(p, new, old.count-1, boundary)
    path_entries = caps.decode(boundary)[2]
    first = levels[0][0]
    require(old_heads[first:] == new_heads[first:] and new_heads[first-1] == path_entries[0][0],
            "preceding complete groups differ")
    used = 0
    for (rank,base,later,_,_), path_entry in zip(levels, path_entries, strict=True):
        prior = old_digits[rank-1] if rank <= len(old_digits) else 0
        if prior:
            require(old.count//p.clocks[rank-1].m-prior == base and prior <= later, "incorrect old group location")
            if prior == later:
                require(old_heads[rank-1] == path_entry[0], "different equal-length rank")
            else:
                require(used < len(groups), "missing rank preservation check")
                p.check_group(rank, base, prior, later, old_heads[rank-1], path_entry[0], groups[used])
                used += 1
    require(used == len(groups), "surplus rank preservation checks")
