"""Online historical row proofs from fixed-coordinate RSA runs with scheduled witness preparation."""

from dataclasses import dataclass
from struct import pack

from delayed_run_schedule import Clock, Span, locate, promotion
import external_prefix_caps as caps
import immutable_run_forest as original
from packed_digit_runs import require
from static_rsa_vector import RunOpenings
from vindex_history import digest, uint

Pin = original.Pin
ZERO = bytes(32)


class Profile(original.Profile):
    def __init__(self, backend, context, horizon, *, arities=None, max_digit_bits=None):
        super().__init__(backend, caps.hashed(b"PR-suite1", context), horizon,
                         arities=arities, max_digit_bits=max_digit_bits)
        self.clocks = tuple(Clock(m, b) for m,b in zip(self.sizes, self.arities))
        require(all(c.b in backend.bases and c.header_size in backend.bases for c in self.clocks),
                "public setup does not cover run and header positions")
        self.one = backend.wire(backend.empty_commitment)
        self.empty_proof = backend.witness_wire(backend.empty_witness)

    def record(self, rank, base, span, commitment):
        return caps.hashed(b"PR-run01", self.context, pack(">BQB", rank, base+span.start, span.height),
                           self.backend.wire(commitment))

    def head(self, rank, base, count, commitment):
        if not count:
            require(commitment == self.backend.empty_commitment, "incorrect empty run header")
            return self.empty(rank)
        return caps.hashed(b"PR-head1", self.context, pack(">BQQ", rank, base, count), self.backend.wire(commitment))

    def make_job(self, rank, group, start, width, get_value):
        return RunOpenings(self.backend, self.degree(rank), start, width, get_value)


@dataclass(frozen=True, slots=True)
class Edit:
    old: bytes
    new: bytes


def header_edits(p, rank, base, count, child_digest, sources):
    backend = p.backend
    clock = p.clocks[rank-1]
    merged = promotion(count+1, clock.b)
    require(len(sources) == (2 if merged else 0), "incorrect source run count")
    single = Span(count, 0)
    additions = {single: backend.point(clock.b, count, child_digest)}
    edits = {}
    if merged:
        for old, c in zip(merged.halves(), sources, strict=True):
            edits[old.slot] = Edit(p.record(rank, base, old, c), ZERO)
        additions[merged] = backend.combine(*sources)
    for span, c in additions.items():
        require(span.slot not in edits, "aliased live and consumed run")
        edits[span.slot] = Edit(ZERO, p.record(rank, base, span, c))
    return additions, edits


def advance(p, old, row, packet):
    require(isinstance(old, Pin) and uint(old.count) and old.count < p.horizon and digest(old.root) and digest(row),
            "invalid paced row append")
    wire = caps.decode(packet)
    require(type(wire) is list and len(wire) == 2 and type(wire[0]) is list and digest(wire[1]), "bad header carry")
    entries, tail = wire
    old_heads, new_heads = [], []
    remaining, carry = old.count, row
    for rank, entry in enumerate(entries, 1):
        require(rank <= len(p.clocks) and carry is not None and type(entry) is list and len(entry) == 3 and
                type(entry[1]) is list and len(entry[1]) <= 2 and type(entry[2]) is list and len(entry[2]) <= 4,
                "bad rank transition")
        clock = p.clocks[rank-1]
        parents, count = divmod(remaining, clock.b)
        base = remaining-count
        header = p.backend.unit(entry[0])
        if remaining:
            old_heads.append(p.head(rank, base, count, header))
        elif not count:
            require(header == p.backend.empty_commitment, "new rank did not start empty")
        remaining = parents
        sources = [p.backend.unit(w) for w in entry[1]]
        _, edits = header_edits(p, rank, base, count, carry, sources)
        ordered = sorted(edits)
        require(len(ordered) == len(entry[2]), "incomplete changed header openings")
        for i, witness in zip(ordered, entry[2], strict=True):
            p.backend.check(clock.header_size, i, edits[i].old, entry[0], witness)
        new = p.backend.change(clock.header_size, header,
                               [(i, p.backend.difference(edits[i].old, edits[i].new)) for i in ordered])
        value = p.head(rank, base, count+1, new)
        if count + 1 == clock.b:
            new_heads.append(p.empty(rank))
            carry = value
        else:
            new_heads.append(value)
            carry = None
    require(carry is None and (remaining or tail == p.end), "unfinished carry or unknown empty tail")
    require(p.pin(old.count, p.fold(old_heads, tail)) == old, "wrong previous run checkpoint")
    return p.pin(old.count+1, p.fold(new_heads, tail))


@dataclass(frozen=True, slots=True)
class Run:
    span: Span
    c: object
    job: object


class Header:
    def __init__(self, p, rank, previous, c, changes, delta):
        self.backend = p.backend
        self.size = p.clocks[rank-1].header_size
        self.previous, self.c, self.changes, self.delta = previous, c, changes, delta
        self.cells = {}  # Only initialized addresses in the reserved header row.
        self.cursor = 0

    def cell(self, i):
        if i < self.cursor:
            return self.cells[i]
        if self.previous is None:
            value, proof = None, self.backend.empty_witness
        else:
            require(self.previous.cursor == self.size, "previous witness row did not finish before publication")
            value, proof = self.previous.cells[i]
        return self.changes.get(i, value), self.backend.update_opening(self.size, i, proof, self.delta)

    def fill(self, i):
        require(self.cursor == i, "out-of-order header cache ticket")
        self.cells[i] = self.cell(i)
        self.cursor += 1


class Archive:
    def __init__(self, p):
        self.p = p
        self.cuts = [p.pin(0, p.end)]
        self.links = [None]
        self.history = [{} for _ in p.clocks]
        self.children = [{} for _ in p.clocks]
        self.jobs = [{} for _ in p.clocks]
        self.serviced = 0
        self.work = {}

    def service(self, time):
        work = dict(ranks=0, tickets=0, header_fields=0, run_steps=0, writes=0, changed_slots=0)
        for level, clock in enumerate(self.p.clocks):
            if time <= clock.m or time % clock.stride:
                break
            children, tickets = clock.tickets(time)
            header = self.history[level][children]
            work["ranks"] += 1
            work["tickets"] += len(tickets)
            for t in tickets:
                lane, offset = divmod(t, clock.lane)
                if not lane:
                    header.fill(offset)
                    work["header_fields"] += 1
                    continue
                start = clock.job(children, lane)
                if start is None:
                    continue
                key = start, lane
                job = self.jobs[level].get(key)
                if job is None:
                    group = (start // clock.b)*clock.b
                    values = self.children[level]
                    job = self.p.make_job(level+1, group, start-group, 1 << lane,
                                          lambda i, data=values, base=group: data[base+i])
                    self.jobs[level][key] = job
                if not job.done:
                    job.step()
                    work["run_steps"] += 1
        self.serviced = time
        self.work = work

    def append(self, row):
        p, backend = self.p, self.p.backend
        old = self.cuts[-1]
        require(digest(row) and old.count < p.horizon, "invalid next row")
        if self.serviced < old.count + 1:
            self.service(old.count + 1)
        remaining = old.count
        tail, carry = self.links[-1], row
        entries, heads, staged = [], [], []
        for rank, clock in enumerate(p.clocks, 1):
            total = remaining
            remaining, count = divmod(total, clock.b)
            base = total-count
            previous = self.history[rank-1][total] if count else None
            if previous:
                require(previous.cursor == clock.header_size, "next child arrived before its old cache was ready")
            old_c = previous.c if previous else backend.empty_commitment
            if tail is not None:
                require(tail.header.name == p.head(rank, base, count, old_c), "different retained partial rank")
                tail = tail.tail
            merged = promotion(count+1, clock.b)
            sources = []
            if merged:
                for half in merged.halves():
                    live, _ = previous.cell(half.slot)
                    require(live is not None and live.span == half, "incorrect old half")
                    sources.append(live.c)
            additions, edits = header_edits(p, rank, base, count, carry, sources)
            changes = {i: None for i in edits}
            for span, c in additions.items():
                job = self.jobs[rank-1].get((base+span.start, span.height))
                require(not span.height or job is not None and job.done, "run was promised before its deadline")
                changes[span.slot] = Run(span, c, job)
            ordered = sorted(edits)
            proofs = []
            for i in ordered:
                old_run, witness = previous.cell(i) if previous else (None, backend.empty_witness)
                name = p.record(rank, base, old_run.span, old_run.c) if old_run else ZERO
                require(name == edits[i].old, "incorrect prior header slot")
                proofs.append(backend.witness_wire(witness))
            delta = tuple((i, backend.difference(edits[i].old, edits[i].new)) for i in ordered)
            new_c = backend.change(clock.header_size, old_c, delta)
            new_header = Header(p, rank, previous, new_c, changes, delta)
            staged.append((rank-1, total, carry, new_header))
            entries.append([backend.wire(old_c), [backend.wire(v) for v in sources], proofs])
            value = p.head(rank, base, count+1, new_c)
            if count + 1 == clock.b:
                heads.append(p.empty(rank))
                carry = value
            else:
                heads.append(value)
                break
        suffix = tail.name if tail else p.end
        proof = caps.encode([entries, suffix])
        for rank in range(len(heads), 0, -1):
            suffix = p.link(rank, heads[rank-1], suffix)
            tail = original.Link(suffix, original.Node(heads[rank-1]), tail)
        pin = p.pin(old.count+1, suffix)
        for level, total, value, header in staged:
            self.children[level][total] = value
            self.history[level][total+1] = header
        self.cuts.append(pin)
        self.links.append(tail)
        self.work.update(writes=len(entries), changed_slots=sum(len(e[2]) for e in entries))
        return pin, proof

    def opening(self, count, position):
        require(uint(count) and count < len(self.cuts) and uint(position) and position < count, "unretained historical row")
        p = self.p
        levels = path(p, count, position)
        rank = levels[0][0]
        prefix, chain = [], []
        link = self.links[count]
        for _ in range(rank-1):
            prefix.append(link.header.name)
            link = link.tail
        for r, base, size, coordinate, span in levels:
            header = self.history[r-1][base+size]
            run, witness = header.cell(span.slot)
            require(run is not None and run.span == span, "historical header selected another run")
            run_proof = run.job.opening(coordinate) if run.job else p.empty_proof
            chain.append([p.backend.wire(header.c), p.backend.witness_wire(witness), p.backend.wire(run.c), run_proof,
                          self.children[r-1][base+coordinate]])
        return caps.encode([prefix, link.tail.name if link.tail else p.end, chain])


def path(p, count, position):
    stop = count
    for r, partial in enumerate(p.digits(count), 1):
        m = p.sizes[r-1]
        start = stop-partial*m
        if start <= position < stop:
            break
        stop = start
    else:
        raise ValueError("position outside original row cutoff")
    levels = []
    for rank in range(r, 0, -1):
        clock = p.clocks[rank-1]
        group, x = divmod(position // clock.m, clock.b)
        size = partial if rank == r else clock.b
        levels.append((rank, group*clock.b, size, x, locate(size, clock.b, x)))
    return levels


def read(p, cp, position, packet):
    require(isinstance(cp, Pin) and digest(cp.root) and uint(position) and position < cp.count, "incorrect row query")
    levels = path(p, cp.count, position)
    rank = levels[0][0]
    wire = caps.decode(packet)
    require(type(wire) is list and len(wire) == 3, "bad paced row proof")
    prefix, tail, chain = wire
    require(type(prefix) is list and len(prefix) == rank-1 and all(map(digest, prefix)) and digest(tail) and
            type(chain) is list and len(chain) == rank and (rank < len(p.digits(cp.count)) or tail == p.end),
            "invalid old rank list")
    first = expected = None
    for (r, base, count, coordinate, span), entry in zip(levels, chain, strict=True):
        require(type(entry) is list and len(entry) == 5 and digest(entry[4]), "invalid historical run opening")
        h, hp, c, cp_run, value = entry
        header_c, run_c = p.backend.unit(h), p.backend.unit(c)
        clock = p.clocks[r-1]
        p.backend.check(clock.header_size, span.slot, p.record(r, base, span, run_c), h, hp)
        p.backend.check(clock.b, coordinate, value, c, cp_run)
        head = p.head(r, base, count, header_c)
        if first is None:
            first = head
        else:
            require(expected == head, "historical rank link mismatch")
        expected = value
    require(p.pin(cp.count, p.fold([*prefix, first], tail)) == cp, "different historical row root")
    return expected
