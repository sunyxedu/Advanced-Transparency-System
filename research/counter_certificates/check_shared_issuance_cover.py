"""Check every subset of actual issued views against two independently verified receipt formats."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path

import binary_historical_control as binary
from check_signed_projection import load
from detached_graph_read import Trust
import external_prefix_caps as caps
import registered_rows as groups
from shared_issuance_cover import Catalogue, verify


def reject(f):
    try:
        f()
    except ValueError:
        return
    raise AssertionError("altered publication evidence accepted")


def inspect(source, views, grouped):
    check = groups.at if grouped else binary.at
    expected = {item[0]: check(source, *item) for item in views}
    catalogue = Catalogue(source, views)
    epochs = len(views) - 1
    tests = mutated = 0
    largest = [0] * (epochs + 2)
    for count in range(epochs + 2):
        for subset in combinations(range(epochs + 1), count):
            wire = catalogue.prove(subset)
            assert verify(source, subset, wire) == {i: expected[i] for i in subset}
            largest[count] = max(largest[count], len(wire))
            reject(lambda: verify(source, subset, wire + b"x"))
            reject(lambda: verify(source, subset, wire[:-1]))
            for off in range(0, len(wire), 23):
                changed = wire[:off] + bytes([wire[off] ^ 1]) + wire[off+1:]
                reject(lambda: verify(source, subset, changed))
                mutated += 1
            tests += 1
    for bad in ((1, 0), (0, 0), (True,), (epochs + 1,)):
        reject(lambda: catalogue.prove(bad))
        reject(lambda: verify(source, bad, b""))
    altered = list(views)
    altered[1] = list(altered[1])
    body = altered[1][1]
    altered[1][1] = body[:-1] + bytes([body[-1] ^ 1])
    reject(lambda: Catalogue(source, altered))
    all_ids = tuple(range(epochs + 1))
    full = catalogue.prove(all_ids)
    return dict(verified_subsets=tests, altered_fields_rejected=mutated,
                catalog_sha256=source[1].history.hex(), all_issuances_shared_bytes=len(full),
                previous_serialized_view_table=len(caps.encode(views)),
                shared_digest=sha256(full).hexdigest(), latest_only_bytes=len(catalogue.prove((epochs,))),
                maximum_bytes_by_selected_count=largest)


def run(d, host, sumdb):
    result = {}
    for name, count in (("sabre128", 4), ("go128", 3)):
        data = d / name
        trust = Trust(*load(data, "trust"))
        signed = load(data, "signed-head")
        ordinary = data / "final-control/ordinary.receipt"
        registered = data / "group-joint" / f"0-{count}.receipt"
        bi = binary.verify_source(trust, (d / "final-binary_issuances.id").read_text().strip(),
                                  [ordinary], host, signed, sumdb)
        bg = groups.verify_source(trust, (d / "final-registered_rows.id").read_text().strip(),
                                  [registered], host, signed, sumdb, grouped=True, joint_births=True)
        assert bi[1].state.raw == bg.terminal.cut.raw and bi[2:] == bg[2:]
        catalogue = Catalogue(bi, load(data / "ordinary", "views"))
        reject(lambda: verify(bg, (1,), catalogue.prove((1,))))
        result[name] = dict(epochs=count, signed_size=bi[2], certified_prefix=bi[1].state.size,
            binary=dict(receipt_bytes=ordinary.stat().st_size, **inspect(bi, load(data / "ordinary", "views"), False)),
            grouped=dict(receipt_bytes=registered.stat().st_size, **inspect(bg, load(data / "group-joint", "views"), True)))
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=Path)
    p.add_argument("receipt_host", type=Path)
    p.add_argument("sumdb", type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.archive, a.receipt_host, a.sumdb), sort_keys=True))
