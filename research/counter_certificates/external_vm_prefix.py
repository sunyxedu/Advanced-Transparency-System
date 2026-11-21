"""Link checked partial RV32 memory images to one persistent source and a fresh directory run."""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess

import checkpoint_service as service
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from external_prefix_work import WorkAtoms
from packed_digit_runs import require
from vindex_history import digest, uint


@dataclass(frozen=True,slots=True)
class View:
    logical: service.State
    continuation: bytes

    @property
    def size(self):
        return self.logical.size

    @property
    def raw(self):
        return self.logical.raw

    @property
    def mapping(self):
        return self.logical.mapping

    def encode(self):
        require(digest(self.continuation), "unbound raw mapper memory")
        return self.logical.encode()+self.continuation

    @classmethod
    def decode(cls, data):
        require(type(data) is bytes and len(data) == 104, "wrong source/directory checkpoint extent")
        return cls(service.State.decode(data[:72]), data[72:])


def output_digest(journal):
    # SDK tagged_struct("risc0.Output", [journal_digest, empty_assumptions], []).
    return sha256(sha256(b"risc0.Output").digest()+sha256(journal).digest()+bytes(32)+b"\x02\x00").digest()


@dataclass(frozen=True,slots=True)
class Profile:
    root: bytes
    proof_image: bytes
    abi: bytes
    path: Path

    @classmethod
    def prepare(cls, host, program, out):
        result = subprocess.run([host,"profile",program,out],capture_output=True,check=True)
        info = json.loads(result.stdout)
        root, image = bytes.fromhex(info["root"]), bytes.fromhex(info["image"])
        require(digest(root) and digest(image), "invalid pinned machine")
        return cls(root,image,sha256(out.read_bytes()).digest(),out)


@contextmanager
def checker(host, profile, po2):
    # This configuration is small. Reuse only the public ABI between witnesses.
    require(sha256(profile.path.read_bytes()).digest() == profile.abi, "changed public machine configuration")
    with subprocess.Popen([host,"check",profile.path,str(po2)],stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
        def check(part):
            require(type(part) is bytes and 0 < len(part) < 1 << 32, "invalid segment payload")
            proc.stdin.write(pack(">I",len(part))+part)
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                raise ValueError("detached machine segment rejected")
            return json.loads(line)
        succeeded = False
        try:
            yield check
            succeeded = True
        finally:
            proc.stdin.close()
            status = proc.wait()
            if succeeded:
                require(status == 0, "detached segment checker did not finish successfully")


def port(obj):
    require(type(obj) is dict and obj.keys() == {"offset","a0","a1"} and uint(obj["offset"])
            and all(uint(obj[k]) and obj[k] < 1 << 32 for k in ("a0","a1")), "invalid private input continuation")
    return pack(">QII",obj["offset"],obj["a0"],obj["a1"])


class Relation:
    def __init__(self, origin, policy, mode, source, directory, po2, *, boot=None, original_cuts=None,tree_catalogue=False):
        require(digest(policy) and mode in (4,9) and type(po2) is int and 15 <= po2 <= 20, "invalid log profile")
        self.policy, self.mode, self.source, self.directory, self.po2 = policy, mode, source, directory, po2
        self.context = caps.hashed(b"RVORIG01", origin,policy,bytes([mode,po2]),WorkAtoms.identifier,
                                   source.root,source.proof_image,source.abi,directory.root,directory.proof_image,directory.abi)
        self.manifest_tag = b"CPSRC002" if tree_catalogue else b"CPSRC001"
        if tree_catalogue:
            self.context = caps.hashed(b"RVCTREE2",self.context)
        start = source.root
        if boot is not None:
            require(type(boot) is VerifiedBoot and boot.program == source.proof_image and boot.policy == policy,
                    "bootstrap belongs to another interpreter or source policy")
            self.context = caps.hashed(b"RVWASM01",self.context,boot.root)
            start = boot.root
        if original_cuts is not None:
            require(original_cuts and all(uint(n) and n > lo for lo,n in zip((0,*original_cuts),original_cuts)),
                    "invalid original checkpoint calendar")
            self.context = caps.hashed(b"RVSCHE01", self.context, caps.encode(original_cuts))
        self.empty = View(service.genesis(mode),start)

    def view(self, state):
        return boundaries.state_digest(self.context,state)

    def ready(self, old, resume, manifest):
        return caps.hashed(b"RVREADY1",self.context,old.encode(),resume,manifest)

    def active(self, role, old, resume, manifest, root, io, total):
        return caps.hashed(b"RVRUN001",self.context,bytes([role]),old.encode(),resume,manifest,root,port(io),pack(">Q",total))

    def ends(self, info, old, role, first, resume, manifest, journal):
        require(type(first) is bool and role in (0,1) and type(journal) is bytes, "unknown VM transition")
        pre, post = (bytes.fromhex(info[k]) for k in ("pre","post"))
        require(digest(pre) and digest(post) and uint(info["input_size"]), "invalid checked machine roots")
        total = info["input_size"]
        if role == 0:
            require(resume == manifest == b"", "extraneous source dependencies")
        else:
            self.check_manifest(old,manifest)
            require(digest(resume), "missing source continuation")
        if first:
            require(pre == (old.continuation if role == 0 else self.directory.root)
                    and port(info["before"]) == bytes(16), "incorrect initial image or private tape")
            prior = self.view(old) if role == 0 else self.ready(old,resume,manifest)
        else:
            prior = self.active(role,old,resume,manifest,pre,info["before"],total)
        if info["exit"] == "split":
            require(info["output"] is None and journal == b"", "unverified intermediate public output")
            return prior, self.active(role,old,resume,manifest,post,info["after"],total), None
        require(info["after"]["offset"] == total and info["output"] == output_digest(journal).hex(),
                "different submitted journal or outstanding assumption")
        if role == 0:
            require(info["exit"] == "pause", "source did not pause with a persistent state")
            self.check_manifest(old,journal)
            return prior, self.ready(old,post,journal), None
        require(info["exit"] == "halt" and len(journal) == 317 and journal[:132] == b"CPWORK01"+manifest,
                "directory did not close on the independently verified raw source")
        new = View(service.State.decode(journal[-72:]),resume)
        require(journal[132:] == service.statement(self.policy,self.mode,old.logical,new.logical)
                and new.size == old.size+int.from_bytes(manifest[48:56],"big"), "incorrect old or new log state")
        return prior, self.view(new), new

    def check_manifest(self, old, value):
        require(type(value) is bytes and len(value) == 124 and value[:40] == self.manifest_tag+self.policy
                and int.from_bytes(value[40:48],"big") == old.size and int.from_bytes(value[48:56],"big") > 0,
                "incorrect original source span or mapper")

    def checked(self, runners):
        def check(_macro, micro, count, body):
            fields = caps.decode(body)
            require(type(fields) is list and len(fields) == 7, "bad machine segment evidence")
            role, first, before, resume, manifest, part, journal = fields
            require(type(role) is int and role in (0,1), "unknown machine role")
            info = runners[role](part)
            prior, post, new = self.ends(info,View.decode(before),role,first,resume,manifest,journal)
            require((micro.lo == 0) == (role == 0 and first) and (micro.hi == count) == (new is not None)
                    and micro.before == prior and micro.after == post, "unlinked source or directory machine state")
        return check

    def build(self, old, folders):
        pieces = []
        resume = manifest = b""
        tip = self.view(old)
        new = None
        for role, folder in enumerate(folders):
            records = json.loads((folder/"segments.json").read_bytes())
            require(records, "missing source or directory execution")
            for i, info in enumerate(records):
                last = i+1 == len(records)
                journal = (folder/"journal").read_bytes() if last else b""
                prior, post, new = self.ends(info,old,role,i == 0,resume,manifest,journal)
                require(tip == prior and last == (info["exit"] != "split"), "disconnected emitted program trace")
                body = caps.encode([role,i == 0,old.encode(),resume,manifest,(folder/f"{i}.part").read_bytes(),journal])
                j = len(pieces)
                pieces.append([caps.Span(j,j+1,prior,post).wire(),body])
                tip = post
                if role == 0 and last:
                    resume, manifest = bytes.fromhex(info["post"]), journal
        require(new is not None, "missing terminal directory state")
        return new, caps.encode(pieces)


@dataclass(frozen=True,slots=True)
class VerifiedBoot:
    program: bytes
    policy: bytes
    root: bytes


def check_boot(profile, policy, parts, check):
    """A cold exact-disclosure bootstrap needs only the current part and these link fields."""
    root, expected_port, total = profile.root, bytes(16), None
    complete = False
    segments = size = 0
    for part in parts:
        require(not complete, "extra interpreter initialization after its publication")
        info = check(part)
        require(bytes.fromhex(info["pre"]) == root and port(info["before"]) == expected_port,
                "unlinked policy initialization")
        if total is None:
            total = info["input_size"]
        require(info["input_size"] == total, "changed bytecode input length")
        root, expected_port = bytes.fromhex(info["post"]), port(info["after"])
        complete = info["exit"] == "pause"
        require((complete and info["output"] == output_digest(b"CPWASM01"+policy).hex()
                 and info["after"]["offset"] == total)
                or (info["exit"] == "split" and info["output"] is None), "unauthenticated WASM bootstrap")
        segments += 1
        size += len(part)
    require(complete, "missing successful interpreter initialization")
    return VerifiedBoot(profile.proof_image,policy,root), dict(segments=segments,witness_bytes=size,input_bytes=total)
