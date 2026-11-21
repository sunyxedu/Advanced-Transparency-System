"""Read an old issued key window from a genuine signed source head and a resolved computation receipt."""

from base64 import b64decode
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from causal_graph_cells import Rules
from causal_graph_receipt import Certificate
from ct_public_prefix import LOGS, signed
import external_prefix_caps as caps
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency


@dataclass(frozen=True)
class Trust:
    origin: str
    policy: bytes
    initial: bytes
    raw_image: bytes
    bits: int
    image: str
    parts: tuple | None = None

    def rules(self):
        return Rules(self.origin.encode(), self.policy, self.initial, self.raw_image, self.bits)


def signed_link(origin, encoded, terminal, sumdb):
    require(type(encoded) is list and len(encoded) == 7, 'malformed original signed link')
    signed_head, sample_size, sample_root, to_sample, to_head, to_pin, after_pin = encoded
    if origin in LOGS:
        log = LOGS[origin]
        n, root = signed(signed_head, log)
        if n > log.size:
            verify_consistency(sample_size, log.size, sample_root, b64decode(log.root), tuple(to_pin))
            verify_consistency(log.size, n, b64decode(log.root), root, tuple(after_pin))
        else:
            require(not to_pin and not after_pin, 'unexpected original CT extension')
    else:
        require(origin == 'sum.golang.org' and sumdb and type(signed_head) is bytes and not to_pin and not after_pin,
                'unsupported signed log origin')
        result = subprocess.run([sumdb, 'verify-head'], input=signed_head, capture_output=True)
        require(result.returncode == 0, 'original Go checkpoint signature failed')
        head = json.loads(result.stdout)
        n, root = head['N'], b64decode(head['Hash'], validate=True)
    verify_consistency(terminal.size, sample_size, terminal.raw, sample_root, tuple(to_sample))
    verify_consistency(sample_size, n, sample_root, root, tuple(to_head))
    return n, root


def open_source(trust, service, host, sumdb=None):
    """Only trust and the verifier binaries are local configuration. All service bytes are untrusted."""
    proof, link = caps.decode(service)
    require(type(proof) is bytes, 'missing certified source history')
    p = trust.rules()
    with TemporaryDirectory() as tmp:
        filename = Path(tmp) / 'receipt'
        filename.write_bytes(proof)
        if trust.parts is None:
            cert = Certificate.verify(p, filename, host, trust.image)
        else:
            graph, source, mode = trust.parts
            cert = Certificate.verify_cap(p, filename, host, trust.image, graph, source, mode)
    n, root = signed_link(trust.origin, link, cert.terminal, sumdb)
    return p, cert, n, root


def read(source, request, response):
    p, cert, _, _ = source
    view, size, raw, name, low, high, latest, issued = request
    bridge, packet = caps.decode(response)
    return cert.read(p, view, size, raw, tuple(bridge), name, low, high, latest, packet, issued=issued)
