"""Split original RFC leaf hashing into authenticated CPU bursts between the mapper and directory."""

from functools import lru_cache
from pathlib import Path
import subprocess
import sys

import checkpoint_manifest as manifest
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from packed_digit_runs import require
from vindex_history import digest, uint

# The same word ISA and SHA-256 program are used by the independent sparse circuit compiler.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from geometric_history.sparse_word_chunks import Layout, Memory, Opening, State, WorkLimit, verify
from geometric_history.word_sha256 import SHA256Program


@lru_cache(maxsize=4)
def cpu_profile(capacity):
    program = SHA256Program(32, capacity)
    return program, Layout(program.program)


def cpu_wire(state):
    return [state.ticks, state.pc, state.a, state.b, state.root]


def cpu_read(fields):
    require(type(fields) is list and len(fields) == 5 and all(uint(x) for x in fields[:4])
            and digest(fields[4]), "invalid microprogram state")
    return State(*fields)


def opening_wire(op):
    return [list(op.addresses), list(op.old_values), list(op.siblings), list(op.slots)]


def opening_read(fields):
    require(type(fields) is list and len(fields) == 4 and all(type(x) is list for x in fields),
            "invalid memory opening")
    return Opening(*(tuple(xs) for xs in fields))


def names_digest(names):
    require(all(key_bytes(k) for k in names), "invalid mapped name")
    return caps.hashed(b"CAPNAMES", caps.encode(sorted(set(names))))


class Source:
    def __init__(self, context, policy, mode, native, project, budget, maximum, work_limit=None):
        require(uint(budget) and budget > 0 and type(maximum) is int and 0 < maximum < 1 << 31,
                "invalid 32-bit word-source profile")
        self.context, self.policy, self.mode = context, policy, mode
        self.native, self.project, self.budget, self.maximum = native, project, budget, maximum
        self.work_limit = WorkLimit(work_limit) if work_limit is not None else None

    def start(self, before):
        return [before.encode(), before.size, caps.hashed(b"CAPROWS0", self.context, before.encode())]

    def idle_hash(self, idle):
        require(type(idle) is list and len(idle) == 3 and uint(idle[1]) and digest(idle[2]), "bad idle state")
        before = service.State.decode(idle[0])
        require(before.size <= idle[1], "invalid original progress")
        return caps.hashed(b"CAPIDLE1", self.context, caps.encode(idle))

    def busy_hash(self, busy):
        require(type(busy) is list and len(busy) == 5 and type(busy[1]) is int and 1 <= busy[1] <= self.maximum
                and digest(busy[2]) and digest(busy[3]), "bad active raw hash")
        self.idle_hash(busy[0])
        cpu_read(busy[-1])
        return caps.hashed(b"CAPBUSY1", self.context, caps.encode(busy))

    def completed_row(self, idle, value, names):
        return [idle[0], idle[1]+1, caps.hashed(b"CAPROWS1", idle[2], idle[1].to_bytes(8, "big"), value, names)]

    def build(self, before, after, records, mappings, tape):
        require(len(records) == len(mappings) == after.size-before.size and records, "wrong original block")
        parts = []
        previous = boundaries.state_digest(self.context, before)
        def push(following, witness):
            nonlocal previous
            i = len(parts)
            parts.append([caps.Span(i, i+1, previous, following).wire(), caps.encode(witness)])
            previous = following
        idle = self.start(before)
        push(self.idle_hash(idle), [0,before.encode()])
        projected = []
        for raw, keys in zip(records, mappings, strict=True):
            value, names = TreeHash.leaf(raw), sorted(set(keys))
            size = len(raw)+1
            require(size <= self.maximum, "record exceeds this word-source profile")
            program, layout = cpu_profile(size)
            memory = Memory(layout, program.inputs(b"\0"+raw, value))
            busy = [idle, size, value, names_digest(names), cpu_wire(memory.state)]
            push(self.busy_hash(busy), [1,idle,raw,value])
            while memory.state.pc != len(program.program.program)-1:
                opening = memory.advance(self.budget, work_limit=self.work_limit)
                new = [*busy[:4],cpu_wire(memory.state)]
                push(self.busy_hash(new), [2,busy,opening_wire(opening)])
                busy = new
            require(memory.state.a == 1, "native raw hash disagrees with the word program")
            idle = self.completed_row(idle, value, busy[3])
            push(self.idle_hash(idle), [3,busy])
            projected.append([value,names])
        push(boundaries.state_digest(self.context,after), [4,idle,projected,tape])
        return caps.encode(parts), len(parts)

    def check(self, _macro, span, count, data):
        op = caps.decode(data)
        require(type(op) is list and op and type(op[0]) is int and op[0] in range(5), "bad word-source instruction")
        code = op[0]
        require((span.lo == 0) == (code == 0) and (span.hi == count) == (code == 4),
                "incorrect original block entry or exit")
        if code == 0:
            require(len(op) == 2, "bad original start")
            old = service.State.decode(op[1])
            prior, new = boundaries.state_digest(self.context, old), self.idle_hash(self.start(old))
        elif code == 1:
            require(len(op) == 4 and type(op[2]) is bytes and digest(op[3]), "bad original record")
            _, idle, raw, value = op
            prior = self.idle_hash(idle)
            size = len(raw)+1
            require(size <= self.maximum, "record exceeds the published input capacity")
            program, layout = cpu_profile(size)
            keys, = self.project([raw])
            # Both the mapper and the initialized SHA machine receive these exact bytes.
            memory = Memory(layout, program.inputs(b"\0"+raw, value))
            new = self.busy_hash([idle,size,value,names_digest(keys),cpu_wire(memory.state)])
        elif code == 2:
            require(len(op) == 3, "bad word-memory burst")
            _, busy, fields = op
            prior = self.busy_hash(busy)
            program, layout = cpu_profile(busy[1])
            state = verify(layout, cpu_read(busy[-1]), opening_read(fields), self.budget, work_limit=self.work_limit)
            require(state.ticks <= program.step_bound(busy[1]), "excess SHA-machine steps")
            new = self.busy_hash([*busy[:4],cpu_wire(state)])
        elif code == 3:
            require(len(op) == 2, "bad completed raw hash")
            busy = op[1]
            prior = self.busy_hash(busy)
            program, _ = cpu_profile(busy[1])
            state = cpu_read(busy[-1])
            require(state.pc == len(program.program.program)-1 and state.a == 1, "incomplete or incorrect RFC leaf hash")
            new = self.idle_hash(self.completed_row(busy[0], busy[2], busy[3]))
        else:
            require(len(op) == 4 and type(op[2]) is list and type(op[3]) is bytes, "bad original block close")
            _, idle, rows, tape = op
            prior = self.idle_hash(idle)
            before = service.State.decode(idle[0])
            require(0 < len(rows) == idle[1]-before.size <= 1 << 20, "wrong number of original rows")
            head, leaves, names = self.start(before), [], []
            for row in rows:
                require(type(row) is list and len(row) == 2 and digest(row[0]) and type(row[1]) is list,
                        "bad normalized original row")
                head = self.completed_row(head, row[0], names_digest(row[1]))
                leaves.append(row[0])
                names.append(row[1])
            require(head == idle, "substituted RFC leaves or mapped labels")
            parsed, _ = manifest.from_leaves(self.policy, before.size, leaves, names)
            result = subprocess.run([self.native], input=parsed.statement()+tape, capture_output=True)
            require(result.returncode == 0 and len(result.stdout) == 185, "invalid guest directory transition")
            after = service.State.decode(result.stdout[113:])
            require(result.stdout == service.statement(self.policy, self.mode, before, after)
                    and after.size == idle[1], "incorrect original or directory state")
            new = boundaries.state_digest(self.context, after)
        require(span.before == prior and span.after == new, "incorrect microprogram state link")
