"""Bind one historic cell to its original CRT page using a column and a constant-value interval."""

from struct import pack

import external_prefix_caps as caps
from crt_epoch_registry import batch_quotients, check_power, combine, prove_power, quotient_target
from historic_key_catalog import SampledRanks
from lifetime_quotients import product
from packed_digit_runs import require
from vindex_history import digest


TAG = b'CRT-cross1'


def column_scope(scope, root, time):
    return caps.hashed(b'CRT-column1', scope, root, pack('>I', time))


def interval_scope(scope, root, slot, start, stop):
    return caps.hashed(b'CRT-interval1', scope, root, pack('>III', slot, start, stop))


def verify(reader, scope, time, slot, message, original, opening):
    s, group = reader.schedule, reader.schedule.group
    require(digest(scope) and type(time) is int and 0 <= time < s.radix and type(slot) is int and 0 <= slot < s.radix
            and type(message) is int and 0 <= message < 1 << 256 and type(opening) is list and len(opening) == 4
            and opening[0] == TAG, "incorrect historic CRT request")
    _, root, column, interval = opening
    require(type(column) is list and len(column) == 3 and type(interval) is list and len(interval) == 6,
            "incorrect historic CRT opening")
    start, stop, y, low_entry, high_entry, life_proof = interval
    require(type(start) is int and type(stop) is int and 0 <= start <= time < stop <= s.radix,
            "queried cell outside its constant-value interval")
    x, column_entry, column_proof = column
    target = quotient_target(group, root, original)
    column_end = reader.endpoint(None, time, column_entry)
    check_power(s, column_scope(scope, root, time), x, target, group.base, column_end, column_proof)
    target = quotient_target(group, root, group.wire(pow(group.base, message, group.modulus)))
    low, high = reader.endpoint(slot, start, low_entry), reader.endpoint(slot, stop, high_entry)
    check_power(s, interval_scope(scope, root, slot, start, stop), y, target, low, high, life_proof)


class Window:
    def __init__(self, registry, scope, columns, original_roots, *, fixed_basis=None):
        s, group, width = registry.schedule, registry.schedule.group, registry.schedule.radix
        count = len(columns)
        require(digest(scope) and 0 < count <= width and len(original_roots) == count and
                all(len(column) == width and all(type(m) is int and 0 <= m < 1 << 256 for m in column)
                    for column in columns), "malformed page epoch")
        self.starts = [[] for _ in range(width)]
        records = []
        for slot in range(width):
            start = 0
            for t in range(1, count + 1):
                if t < count and columns[t][slot] == columns[start][slot]:
                    continue
                self.starts[slot].append((start, len(records)))
                records.append((slot, start, t, columns[start][slot]))
                start = t
        require(len(records) <= width + count - 1 and all(sum(a != b for a, b in zip(prev, nxt, strict=True)) <= 1
                for prev, nxt in zip(columns, columns[1:])), "multiple local slot mutations at one version")
        self.lookup = [SampledRanks(max(1, (width-1).bit_length()), (t for t, _ in span)) for span in self.starts]
        exponent, _ = combine((m, registry.primes[i][t]) for t, col in enumerate(columns) for i, m in enumerate(col))
        self.root = group.wire(pow(group.base, exponent, group.modulus))
        self.columns = []
        for t, (x, e) in enumerate(batch_quotients(group, exponent, registry.columns[:count])):
            if fixed_basis is None:
                original = group.wire(pow(group.base, e, group.modulus))
            else:
                original = fixed_basis.root(columns[t])
                x = quotient_target(group, x, fixed_basis.column_quotient(t, columns[t]))
            require(original == original_roots[t], "CRT column differs from the actual original head")
            target = quotient_target(group, self.root, original)
            cert = prove_power(s, column_scope(scope, self.root, t), x, target, group.base,
                               registry.endpoint(None, t), registry.columns[t])
            self.columns.append(caps.encode([x, registry.evidence(None, t), cert]))
        intervals = [product(registry.primes[i][a:b]) for i, a, b, _ in records]
        self.intervals = []
        factors = batch_quotients(group, exponent, intervals)
        for (slot, start, stop, m), modulus, (y, residue) in zip(records, intervals, factors, strict=True):
            require(residue == m, "incorrect constant-value CRT residue")
            target = quotient_target(group, self.root, group.wire(pow(group.base, m, group.modulus)))
            cert = prove_power(s, interval_scope(scope, self.root, slot, start, stop), y, target,
                               registry.endpoint(slot, start), registry.endpoint(slot, stop), modulus)
            self.intervals.append((m, caps.encode([start, stop, y, registry.evidence(slot, start),
                                                   registry.evidence(slot, stop), cert])))

    def opening(self, time, slot):
        require(type(slot) is int and 0 <= slot < len(self.starts) and type(time) is int
                and 0 <= time < len(self.columns), "unknown CRT page coordinate")
        starts = self.starts[slot]
        i = self.lookup[slot].floor(time)
        m, interval = self.intervals[starts[i][1]]
        return m, [TAG, self.root, caps.decode(self.columns[time]), caps.decode(interval)]
