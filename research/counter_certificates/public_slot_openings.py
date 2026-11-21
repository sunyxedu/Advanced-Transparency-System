"""Client of the public-parameter Boolean opening service used for comparison transcripts."""

from contextlib import contextmanager
import json
from subprocess import PIPE, Popen

from packed_digit_runs import require


class PublicSlots:
    def __init__(self, process):
        self.process = process

    def call(self, op, **fields):
        request = json.dumps(dict(op=op, **fields), separators=(",", ":"))
        self.process.stdin.write(request + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        require(bool(line), "Boolean opening process stopped")
        response = json.loads(line)
        require(isinstance(response, dict), "invalid Boolean opening response")
        require("error" not in response, "Boolean opening rejected: " + str(response.get("error", "")))
        return response

    def add(self, root, assignments):
        return bytes.fromhex(self.call("add", root=root.hex(), slots=list(assignments))["root"])

    def open(self, values, slots):
        reply = self.call("open", values=values, slots=list(slots))
        return [bytes.fromhex(reply["root"]), bytes.fromhex(reply["proof"])], {
            k: reply[k] for k in ("root_terms", "direct_auxiliary_terms", "opened_values")}

    def read(self, root, proof, slots):
        return self.call("read", root=root.hex(), proof=proof.hex(), slots=list(slots))["versions"]


@contextmanager
def service(binary, parameters, expected_sha256):
    with Popen([str(binary), "serve", str(parameters)], text=True, stdin=PIPE, stdout=PIPE) as process:
        try:
            engine = PublicSlots(process)
            info = engine.call("parameters")
            require(info["sha256"] == expected_sha256.hex(), "different public setup")
            engine.fingerprint = expected_sha256
            engine.widths = tuple(info["widths"])
            engine.size = info["capacity"]
            yield engine
        finally:
            process.stdin.close()
