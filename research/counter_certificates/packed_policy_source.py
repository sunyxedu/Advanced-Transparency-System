"""Bind original RFC leaves and arbitrary persistent word-policy outputs to one directory transition."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

import checkpoint_manifest as manifest
import checkpoint_service as service
from ct_semantic_index import key_bytes
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from external_vm_prefix import View
from packed_digit_runs import require
from vindex_history import digest,uint

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from geometric_history.packed_sha_calls import Blob,SHA
from geometric_history import packed_line_opening as dual
from geometric_history.packed_trace_circuit import Circuit
from geometric_history.packed_trace_opening import StreamingWord,TableRootMismatch,read
from geometric_history.packed_trace_ram import Tape
from geometric_history.packed_trace_table import Grid


@dataclass(slots=True)
class Sealed:
    root: bytes
    meta: bytes
    word: StreamingWord | dual.DualLineWord
    compressions: int
    batches: int


class Codec:
    def __init__(self, origin, policy, mode, native, repetitions, *, lines=False,tree_catalogue=False):
        require(type(repetitions) is int and 1 <= repetitions <= 4096,"invalid table test count")
        self.policy, self.native, self.mode, self.repetitions = policy,native,mode,repetitions
        self.grid = Grid(policy.program.width)
        self.identifier = caps.hashed(b"PWSRCID1",policy.identifier,caps.encode([self.grid.field.modulus,repetitions]))
        self.lines = lines
        if lines:
            self.identifier = caps.hashed(b"PWDULID1",self.identifier)
        self.tree_catalogue = tree_catalogue
        if tree_catalogue:
            self.identifier = caps.hashed(b"PWCTREE2",self.identifier)
        self.application = caps.hashed(b"PWLOGID1",origin,self.identifier,bytes([mode]),sha256(native.read_bytes()).digest())
        self.genesis = View(service.genesis(mode),policy.state_root(policy.initial))

    def metadata(self, span, meta):
        fields = caps.decode(meta)
        require(type(fields) is list and len(fields) == 4,"wrong source table metadata")
        start,end,rows,directory = fields
        old,new = View.decode(start),View.decode(end)
        require(boundaries.state_digest(self.application,old) == span.before
                and boundaries.state_digest(self.application,new) == span.after,"unbound mapper state or directory")
        require(type(rows) is list and 0 < len(rows) == new.size-old.size <= 1 << 20 and type(directory) is bytes,
                "wrong number of original records")
        for row in rows:
            require(type(row) is list and len(row) == 4 and uint(row[0]) and row[0] <= self.policy.capacity
                    and digest(row[1]) and type(row[2]) is list and all(map(key_bytes,row[2]))
                    and type(row[3]) is bytes,"invalid mapped row")
        return old,new,rows,directory

    def graph(self, context, span, meta, witness=None, *, mix_first=False):
        old,new,rows,_ = self.metadata(span,meta)
        scope = caps.hashed(b"PWDATAG1",context,span.wire(),caps.hashed(b"PWMETA01",meta))
        c = Circuit(self.grid,scope,mix_first=mix_first)
        capture = witness is not None
        s = SHA(c,capture=capture)
        state = raws = None
        if capture:
            state,raws = witness
            require(len(raws) == len(rows),"wrong private source count")
        start = s.private(len(self.policy.initial)*s.unit,self.policy.state_bytes(state) if capture else None)
        tag = s.literal(self.policy.state_tag)
        s.claim(s.digest(s.concat(tag,start)),old.continuation)
        state_wires = start.wires
        for i,(size,leaf,keys,trace) in enumerate(rows):
            raw = s.private(size,raws[i] if capture else None)
            s.claim(s.digest(s.concat(s.literal(b"\x00"),raw)),leaf)
            state_wires = self.policy.wire_step(c,state_wires,raw,keys,Tape.parse(trace))
            if capture:
                state,_,_ = self.policy.derive(state,raws[i])
        finish = Blob(start.size,state_wires,self.policy.state_bytes(state) if capture else None)
        s.claim(s.digest(s.concat(tag,finish)),new.continuation)
        batches = s.finish()
        return c,s.inputs,len(s.calls),batches

    def make(self, context, span, data, bound):
        require(bound,"packed source requires authenticated raw boundaries")
        meta,state,raw = caps.decode(data)
        c,inputs,compressions,batches = self.graph(context,span,meta,(state,raw))
        word_type = dual.DualLineWord if self.lines else StreamingWord
        word = word_type(c,c.values(inputs),256)
        witness = caps.hashed(b"PWWIT001",context,span.wire(),meta)
        cap = caps.hashed(b"PWROOT01",context,span.wire(),witness,word.root)
        return Sealed(witness+cap,meta,word,compressions,batches)

    def open(self, sealed, _span, seed):
        return [sealed.meta,sealed.word.root,sealed.word.open(seed,self.repetitions)]

    def check(self, context, span, root, seed, opening, check_directory):
        require(type(opening) is list and len(opening) == 3,"missing packed source opening")
        meta,cap,packet = opening
        require(type(meta) is bytes and digest(cap) and type(packet) is bytes,"invalid source commitment")
        witness = caps.hashed(b"PWWIT001",context,span.wire(),meta)
        require(root == witness+caps.hashed(b"PWROOT01",context,span.wire(),witness,cap),
                "different source witness or table root")
        c,_,_,_ = self.graph(context,span,meta)
        check = dual.read if self.lines else read
        try:
            check(c,cap,seed,self.repetitions,packet)
        except TableRootMismatch:
            # The original wire format allocated XOR before its public rotation mask. Its signed
            # statement and all equations are identical; its committed column ordinals differ.
            c,_,_,_ = self.graph(context,span,meta,mix_first=True)
            check(c,cap,seed,self.repetitions,packet)
        check_directory(span,meta)
        return len(c.gates)+len(c.aux)

    def directory(self, span, meta):
        old,new,rows,tape = self.metadata(span,meta)
        self._check_directory(old,new,[r[1] for r in rows],[r[2] for r in rows],tape)

    def _check_directory(self,old,new,leaves,keys,tape):
        source,_ = manifest.from_leaves(self.policy.identifier,old.size,leaves,keys,tree_catalogue=self.tree_catalogue)
        result = subprocess.run([self.native,"--ordered-source"],input=source.statement()+tape,capture_output=True)
        require(result.returncode == 0 and result.stdout == service.statement(self.policy.identifier,self.mode,
                old.logical,new.logical),"incorrect directory update for the certified original rows")

    def literal(self,span,data):
        fields = caps.decode(data)
        require(type(fields) is list and len(fields) == 5,"wrong directly disclosed witness")
        start,end,state,raw,directory = fields
        old,new = View.decode(start),View.decode(end)
        require(type(state) is list and self.policy.state_root(state) == old.continuation and type(raw) is list
                and 0 < len(raw) == new.size-old.size and type(directory) is bytes
                and boundaries.state_digest(self.application,old) == span.before
                and boundaries.state_digest(self.application,new) == span.after,"incorrect directly disclosed original interval")
        leaves,names = [],[]
        for record in raw:
            state,keys,_ = self.policy.derive(state,record,routing=False)
            leaves.append(sha256(b"\x00"+record).digest())
            names.append(keys)
        require(self.policy.state_root(state) == new.continuation,"different replayed policy outcome")
        self._check_directory(old,new,leaves,names,directory)


class MeasuredCodec(Codec):
    def __init__(self,*args,cuts,**kwargs):
        super().__init__(*args,**kwargs)
        self.identifier = caps.hashed(b"PWTABLE1",self.identifier)
        self.application = caps.hashed(b"PWCUTS01",self.application,self.identifier,caps.encode(cuts))

    @staticmethod
    def word_mass(sealed):
        circuit = sealed.word.circuit
        return len(circuit.gates)+len(circuit.aux)

    @staticmethod
    def open_mass(opening):
        require(type(opening) is list and len(opening) == 2 and uint(opening[1]) and opening[1] > 0,
                "invalid table-count opening")
        return opening[1]

    def open(self,sealed,span,seed):
        return [super().open(sealed,span,seed),self.word_mass(sealed)]

    def check(self,context,span,root,seed,opening,check_directory):
        mass = self.open_mass(opening)
        require(super().check(context,span,root,seed,opening[0],check_directory) == mass,
                "incorrect claimed amount of packed work")
