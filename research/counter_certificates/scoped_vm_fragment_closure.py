"""Attach coarsest verified scope fragments to an original native memory root without redisclosing leaf fragments."""

from io import BytesIO
import json
from os import fstat, pread
from struct import pack

from packed_digit_runs import require
from scoped_many_pages import merge_many, verify_many
from scoped_page_contract import Builder, Desc
from scoped_vm_groups import id_bytes, load_rows
import scoped_vm_wire as wire


def varint(n):
    out = bytearray()
    while n >= 128:
        out.append(128 + (n & 127))
        n >>= 7
    out.append(n)
    return bytes(out)


def gap_from(source, maximum):
    if not maximum:
        return 0
    value = 0
    for shift in range(0, maximum.bit_length(), 7):
        cell = wire.number(source, 1)
        value |= (cell & 127) << shift
        if cell < 128:
            require(value <= maximum and (not shift or cell), "noncanonical native address gap")
            return value
    raise ValueError("native address gap exceeds fragment")


def encode_fragments(suite, nodes):
    tokens, catalogue = [], {}
    singletons = residual = 0

    def use(value):
        catalogue.setdefault(value, len(catalogue))
        tokens.append((True, value))

    def emit(fragment):
        nonlocal singletons, residual
        d = fragment.summary
        if d.count == 1:
            singletons += 1
            return
        residual += d.count
        rows = suite.entries(fragment)
        end, pos = d.base + (1 << d.height), d.base
        for start in range(0, d.count, 8):
            group = rows[start:start+8]
            if d.before != d.after:
                mask = sum((a != b) << j for j, (_, a, b) in enumerate(group))
                tokens.append((False, bytes([mask])))
            for j, (p, a, b) in enumerate(group):
                maximum = end - pos - (d.count-start-j)
                require(0 <= p-pos <= maximum, "fragment has an impossible address")
                if maximum:
                    tokens.append((False, varint(p-pos)))
                use(a)
                if a != b:
                    use(b)
                pos = p+1

    top, proof = merge_many(suite, nodes, emit_union=emit)
    data = bytearray(wire.field(proof))
    if catalogue:
        references = sum(is_hash for is_hash, _ in tokens)
        width = id_bytes(len(catalogue))
        pooled = 4 + 32*len(catalogue) + width*references < 32*references
        data.append(pooled)
        if pooled:
            data.extend(pack(">I", len(catalogue)) + b"".join(catalogue))
        for is_hash, value in tokens:
            data.extend(catalogue[value].to_bytes(width, "big") if is_hash and pooled else value)
    require(singletons+residual == top.summary.count, "missing union pages in compressed closure")
    return bytes(data)


def prepare(out, profile, po2, *, labels=None):
    suite = wire.scope_domain(profile, po2)
    rows = load_rows(out / "leaf-rows.jsonl")
    cuts_by_label = json.loads((out / "partitions.json").read_bytes())["cuts"]
    seen = {}
    for label, ends in cuts_by_label.items():
        if labels is not None and label not in labels:
            continue
        path = out / f"fragments-{label}.closure"
        signature = tuple(ends)
        if signature in seen:
            path.write_bytes(seen[signature].read_bytes())
        elif len(ends) == 1:
            path.write_bytes(b"")
        else:
            groups, first = [], 0
            for end in ends:
                local = {}
                for segment in rows[first:end]:
                    for p,a,b in segment:
                        require(p not in local or local[p][1] == a, "different real local memory")
                        local[p] = (local[p][0] if p in local else a, b)
                groups.append(suite.build([(p,*local[p]) for p in sorted(local)]))
                first = end
            path.write_bytes(encode_fragments(suite, groups))
        seen[signature] = path


class Residual:
    def __init__(self, suite, stream, work):
        self.suite, self.stream, self.work = suite, stream, work
        self.started = False
        self.values = []
        self.file_offset = None
        self.dictionary_count = 0
        self.width = self.used = self.extractable = self.remaining = 0

    def start(self):
        self.started = True
        mode = wire.number(self.stream,1)
        require(mode <= 1, "unknown residual page digest encoding")
        count = wire.number(self.stream) if mode else 0
        require(not mode or 0 < count <= 2*wire.PAGES, "invalid residual digest table")
        self.dictionary_count = count
        if isinstance(self.stream,BytesIO):
            self.values = [wire.take(self.stream,32) for _ in range(count)]
        elif count:
            self.file_offset = self.stream.tell()
            require(32*count <= fstat(self.stream.fileno()).st_size-self.file_offset, "truncated residual digest table")
            self.stream.seek(32*count, 1)
        self.width = id_bytes(count) if count else 0

    def value(self):
        if not self.dictionary_count:
            return wire.take(self.stream,32)
        index = wire.number(self.stream,self.width)
        require(index < self.dictionary_count and index <= self.used, "invalid residual page reference")
        self.used += index == self.used
        if self.file_offset is not None:
            value = pread(self.stream.fileno(), 32, self.file_offset + 32*index)
            require(len(value) == 32,"truncated external digest")
            return value
        return self.values[index]

    def rows(self,d):
        if d.count == 1:
            self.extractable += 1
            yield d.base,d.before,d.after
            return
        if not self.started:
            self.start()
        self.remaining += d.count
        fragment = Builder(self.suite,retain=False,work=self.work)
        end,pos = d.base+(1 << d.height),d.base
        for first in range(0,d.count,8):
            n = min(8,d.count-first)
            changed = wire.number(self.stream,1) if d.before != d.after else 0
            require(changed < 1 << n,"spurious change flags")
            for j in range(n):
                maximum = end-pos-(d.count-first-j)
                require(maximum >= 0,"overfull residual page stream")
                p = pos+gap_from(self.stream,maximum)
                a = self.value()
                modified = (changed >> j) & 1
                b = self.value() if modified else a
                require(not modified or a != b,"redundant page update")
                fragment.push(self.suite._opaque(Desc(p,0,1,a,b)))
                pos = p+1
                yield p,a,b
        require(fragment.finish().summary == d,"exposed pages do not open their specific authenticated fragment")

    def finish(self):
        require(self.used == self.dictionary_count and not self.stream.read(1), "unused residual page evidence")


def verify(suite, roots, extra, joins, openings):
    source = BytesIO(extra)
    proof = wire.read_field(source,len(extra))
    residual = Residual(suite,source,openings)
    rows = []
    root = verify_many(suite, roots, proof, work=joins, emit_union=lambda d: rows.extend(residual.rows(d)))
    residual.finish()
    require(root.count == len(rows),"different number of joined pages")
    return rows, dict(recovered_from_stitch=residual.extractable, separately_opened_pages=residual.remaining,
                      native_digest_table=residual.dictionary_count, stitch_wire_bytes=4+len(proof),
                      residual_wire_bytes=len(extra)-len(proof)-4)
