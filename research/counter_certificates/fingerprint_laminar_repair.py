"""Separate unknown record location from erasure-only payload recovery across scoped caches."""

from hashlib import sha256

from ct_semantic_index import varint
from laminar_window_repair import Codec, Demand, Plan
from packed_digit_runs import require
from prefix_moment_archive import P
from signed_laminar_payload import digits, ncolumns, record
from universal_row_repair import raw_fields


def fingerprint(value):
    return raw_fields(sha256(b'Laminar-record-v1\0' + value).digest())


def as_erasures(d):
    return Demand(d.lo, d.hi, min(d.hi - d.lo, d.erasures + d.errors))


def column_packets(code, vectors):
    return [code.encode(column) for column in zip(*vectors, strict=True)]


class FingerprintRepair:
    def __init__(self, n, demands, seed=0, *, matrices=None):
        self.demands = tuple(demands)
        require(type(n) is int and n > 0 and self.demands, 'empty subscriber family')
        tag_demands = [d for d in self.demands if d.errors]
        tags = Plan(n, tag_demands)
        payload = Plan(n, [as_erasures(d) for d in self.demands])
        if matrices is None:
            self.tags = Codec.generate(tags, prime=P, seed=seed)
            self.payload = Codec.generate(payload, prime=P, seed=seed+1)
        else:
            self.tags = Codec(tags, P, matrices[0])
            self.payload = Codec(payload, P, matrices[1])

    def publish(self, rows):
        require(len(rows) == self.payload.plan.size and all(type(x) is bytes for x in rows),
                'wrong source sequence')
        width = max(len(varint(len(v))) + len(v) for v in rows)
        tags = column_packets(self.tags, [fingerprint(v) for v in rows]) if self.tags.rows else []
        payload = column_packets(self.payload, [digits(v, width) for v in rows])
        return [b'LWhybrid1', width, b''.join(tags), b''.join(payload)]

    def _columns(self, code, d, body, lanes):
        span = code.plan.total * code.word_bytes
        require(type(body) is bytes and len(body) == span * lanes, 'incorrect parity extent')
        for j in range(lanes):
            yield code.local_packet(d, body[j*span:(j+1)*span])

    def recover(self, packet, d, cache):
        require(d in self.demands and len(cache) == d.hi-d.lo and
                all(x is None or type(x) is bytes for x in cache), 'wrong subscriber cache')
        require(type(packet) is list and len(packet) == 4 and packet[0] == b'LWhybrid1', 'unknown repair format')
        _, width, tag_pool, payload_pool = packet
        width_words = ncolumns(width)
        holes = {i for i, x in enumerate(cache) if x is None}
        require(len(holes) <= d.erasures, 'too many erased records')
        tag_words = 5 if self.tags.rows else 0
        require(type(tag_pool) is bytes and len(tag_pool) == tag_words*self.tags.plan.total*self.tags.word_bytes,
                'incorrect global tag pool length')
        bad = set(holes)
        true_tags = None
        if d.errors:
            tagged = [None if x is None else fingerprint(x) for x in cache]
            true_tags = [[] for _ in tagged]
            for k, check in enumerate(self._columns(self.tags, d, tag_pool, tag_words)):
                local = [None if x is None else x[k] for x in tagged]
                recovered = self.tags.decode_local(d, local, check)
                for row, x in zip(true_tags, recovered, strict=True):
                    row.append(x)
            bad.update(i for i, x in enumerate(tagged) if x is not None and tuple(true_tags[i]) != x)
            require(len(bad) <= len(holes)+d.errors, 'too many incorrect fingerprints')
        fixed = [[] for _ in cache]
        known = [None if i in bad else digits(x, width) for i, x in enumerate(cache)]
        erased = as_erasures(d)
        for k, check in enumerate(self._columns(self.payload, erased, payload_pool, width_words)):
            local = [None if x is None else x[k] for x in known]
            recovered = self.payload.decode_local(erased, local, check)
            for row, x in zip(fixed, recovered, strict=True):
                row.append(x)
        result = [record(row, width) for row in fixed]
        if true_tags is not None:
            require(all(tuple(v) == fingerprint(x) for v,x in zip(true_tags,result,strict=True)), 'incorrect record tag')
        return result, bad
