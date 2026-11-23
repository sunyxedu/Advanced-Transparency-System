"""A fresh local TCP recipient with only its public installation, old pins and original query."""

from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import socket
from time import perf_counter_ns

import binary_historical_control
from check_extension_crossover import brotli_bytes
from check_interleaved_cold_cost import answer_wire
from check_original_gap_cold_cost import elapsed_patch
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from multihead_repair_receiver import transport
from native_link_inputs import read_raw
from packed_digit_runs import require
import partial_raw_gap_service as gaps
from partial_wasm_guard import sparse_evaluate
import rank_batch_service as indexed
import raw_row_projection as rows
import registered_rows
import row_projection_transport as columns
import shared_window_codec as codec
import shared_window_service as sessions


def verify(role, method, data):
    _, trust, _, _, _, notes = config("sabre")
    dates = caps.decode(Path("input/dates").read_bytes())
    qs = sessions.read_questions(codec.decode(Path("input/req").read_bytes()))
    host = Path("installed/stock-verifier").resolve()
    phases = {}
    with ExitStack() as stack:
        for module in (gaps, rows, binary_historical_control, registered_rows):
            stack.enter_context(elapsed_patch(module, "verified_journal", phases))
        if method == "index":
            obj = caps.decode(brotli_bytes(data[4:], compress=False)) if data.startswith(b"QXbr") else codec.decode(data)
            tag, cert, encoded, body = obj
            signature = caps.decode(encoded)
            image = Path("installed/index-" + role).read_text().strip()
            if role == "ordinary":
                require(tag == b"RBcold01", "wrong indexed ordinary source")
                ans, _ = indexed.cold(trust, image, host, notes, qs, caps.encode([tag, cert, signature, body]))
            else:
                require(tag == b"GXcold01", "wrong indexed grouped source")
                source = sessions.original_source(role, trust, image, host, notes, caps.encode([cert, signature]))
                ans = sessions.verify(role, source, qs, body)
            work = dict(receipt_bytes=len(cert), source_tag=tag.decode())
        else:
            guard = Path("installed/guard").resolve()
            installed = json.loads(Path("installed/guard-profile").read_bytes())
            require(installed["policy"] == trust.policy.hex() and sha256(guard.read_bytes()).hexdigest() == installed["sha256"],
                    "wrong original native guard")
            obj = columns.restore(transport(data), qs, expected_dates=dates)
            if method.startswith("literal"):
                signal, values = read_raw(obj, dates)
                leaves = [TreeHash.leaf(value) for value in values]
                held, high = gaps.raw_context(trust, dates, qs, signal, leaves, notes)
                names = sparse_evaluate(guard, [(len(v), [(0, v)] if v else []) for v in values])
                ans, where = gaps.answer(trust, role, dates, qs, held, leaves, names, values.__getitem__)
                work = dict(source_rows=len(values), external_signed_size=high, returned_positions=len(where),
                            receipt_bytes=0, source_tag=obj[0].decode())
            elif method == "gap":
                require(obj[0] == b"RGpage01", "wrong original gap-page source")
                image = Path("installed/guest-id").read_text().strip()
                ans, work = gaps.read(trust, role, dates, qs, obj, image, host, guard, notes, sparse=True)
                work["source_tag"] = obj[0].decode()
            else:
                require(method == "row" and obj[0] in (b"RRpgLog1", b"RRlog001"), "wrong full-row source")
                image = Path("installed/row-pages" if obj[0] == b"RRpgLog1" else "installed/row-single").read_text().strip()
                ans, work = rows.read(trust, role, dates, qs, obj, image, host, guard, notes, sparse=True)
                work["source_tag"] = obj[0].decode()
    calls = phases.get("verified_journal", (0, 0))[0]
    require(calls == (0 if method.startswith("literal") else 1), "cold receiver did not check its genuine stock seal")
    return ans, work, calls


def receive(port, role, method):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.settimeout(120)
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        stream.connect(("127.0.0.1", port))
        start = perf_counter_ns()
        stream.sendall(b"R")
        data = bytearray()
        first = last = None
        while block := stream.recv(65536):
            last = perf_counter_ns()
            if first is None:
                first = last
            data.extend(block)
            require(len(data) <= 64 << 20, "oversized cold response")
        eof = perf_counter_ns()
    require(last is not None, "empty source response")
    ans, stats, calls = verify(role, method, bytes(data))
    done = perf_counter_ns()
    encoded = answer_wire(ans)
    digests = caps.encode([sha256(caps.encode(v)).digest() for v in ans])
    finish = perf_counter_ns()
    print(json.dumps(dict(start_ns=start, first_ns=first, last_ns=last, eof_ns=eof, done_ns=done,
                          rendered_ns=finish, wire_bytes=len(data), wire_sha256=sha256(data).hexdigest(),
                          bodies_sha256=sha256(encoded).hexdigest(), digest_sha256=sha256(digests).hexdigest(),
                          output_rows=len(ans), output_refs=sum(map(len, ans)), receipt_checks=calls, work=stats)))


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("port", type=int)
    p.add_argument("role", choices=("ordinary", "grouped"))
    p.add_argument("method", choices=("literal", "literal-old", "row", "gap", "index"))
    args = p.parse_args()
    receive(args.port, args.role, args.method)
