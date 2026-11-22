"""Detached VM frame checks shared by scoped executions and the original absolute-state control."""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
from struct import pack
import subprocess

import external_vm_prefix as vm
from packed_digit_runs import require
from vindex_history import digest, uint


ZERO_PORT = {"offset": 0, "a0": 0, "a1": 0}


@contextmanager
def framed_checker(command):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        def check(body):
            require(type(body) is bytes and 0 < len(body) < 1 << 32, "invalid RV packet")
            proc.stdin.write(pack(">I", len(body)) + body)
            proc.stdin.flush()
            result = proc.stdout.readline()
            require(result, "native RV verifier rejected the execution")
            return json.loads(result)

        try:
            yield check
        finally:
            proc.stdin.close()
        require(proc.wait() == 0, "native RV verifier exited unsuccessfully")


def native_checker(host, profile, po2, action):
    require(sha256(profile.path.read_bytes()).digest() == profile.abi, "changed trusted RV ABI")
    return framed_checker([host, action, profile.path, str(po2)])


class Ports:
    """Link real execution effects before applying a source or directory journal."""

    def __init__(self):
        self.current = ZERO_PORT
        self.total = None
        self.exit = None
        self.output = None
        self.cycles = self.paging = self.pages = self.segments = 0

    def advance(self, info):
        require(self.exit in (None, "split") and vm.port(info["before"]) == vm.port(self.current)
                and uint(info["input_size"]) and (self.total is None or self.total == info["input_size"]),
                "different VM input port or data after termination")
        self.total = info["input_size"]
        self.current = info["after"]
        vm.port(self.current)
        require(info["before"]["offset"] <= self.current["offset"] <= self.total
                and info["exit"] in ("split", "pause", "halt"), "invalid VM continuation")
        self.exit, self.output = info["exit"], info["output"]
        require((self.exit == "split") == (self.output is None), "premature or missing VM output")
        self.cycles += info["cycles"]
        self.paging += info["paging"]
        self.pages += info["pages"]
        self.segments += 1

    def finish(self, pre, post, expected_exit, journal):
        require(digest(pre) and digest(post) and self.segments and self.exit == expected_exit
                and self.current["offset"] == self.total and self.output == vm.output_digest(journal).hex(),
                "incorrect VM frame endpoint or unattested journal")
        return {"pre": pre.hex(), "post": post.hex(), "before": ZERO_PORT, "after": self.current,
                "input_size": self.total, "exit": self.exit, "output": self.output}

    def counts(self):
        return dict(segments=self.segments, cycles=self.cycles, paging=self.paging, page_visits=self.pages)


@dataclass(frozen=True)
class Frame:
    statement: dict
    journal: bytes
    costs: dict


def original_parts(folder):
    paths = sorted(folder.glob("*.part"), key=lambda path: int(path.stem))
    require(paths and [int(path.stem) for path in paths] == list(range(len(paths))),
            "missing original VM segment")
    return paths


def absolute_frame(folder, pre, expected_exit, check):
    ports = Ports()
    post = pre
    nbytes = siblings = changed_pages = old_forks = changed_forks = 0
    changed_available = True
    for file in original_parts(folder):
        packet = file.read_bytes()
        info = check(packet)
        require(bytes.fromhex(info["pre"]) == post, "disconnected absolute source segment")
        post = bytes.fromhex(info["post"])
        ports.advance(info)
        nbytes += 4 + len(packet)
        siblings += info["siblings"]
        old_forks += info["siblings"] + info["pages"] - 1
        if "changed_pages" in info:
            changed_pages += info["changed_pages"]
            changed_forks += info["changed_forks"]
        else:
            changed_available = False
    journal = (folder / "journal").read_bytes()
    # Eight-byte codec, segment count, length-prefixed journal and public ending root.
    nbytes += 8 + 4 + 4 + len(journal) + 32
    costs = dict(ports.counts(), wire_bytes=nbytes, siblings=siblings, old_forks=old_forks)
    if changed_available:
        costs.update(changed_pages=changed_pages, changed_forks=changed_forks)
    return Frame(ports.finish(pre, post, expected_exit, journal), journal, costs)


def boot_claim(profile, policy, frame):
    check = frame.statement
    require(check["pre"] == profile.root.hex() and frame.journal == b"CPWASM01" + policy
            and check["exit"] == "pause" and check["output"] == vm.output_digest(frame.journal).hex(),
            "incorrect interpreter or policy initialization")
    return vm.VerifiedBoot(profile.proof_image, policy, bytes.fromhex(check["post"]))


def apply_release(relation, before, source, directory, expected_size):
    initial, ready, state = relation.ends(source.statement, before, 0, True, b"", b"", source.journal)
    require(initial == relation.view(before) and state is None, "source release did not start at the old head")
    prior, finished, new = relation.ends(directory.statement, before, 1, True,
                                         bytes.fromhex(source.statement["post"]), source.journal, directory.journal)
    require(prior == ready and new is not None and finished == relation.view(new)
            and new.size == expected_size, "unverified directory source or wrong original publication")
    return new
