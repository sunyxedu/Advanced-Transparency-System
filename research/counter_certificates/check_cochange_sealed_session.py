"""Open two genuine old Go raw/semantic cuts using one stock sparse-continuation receipt in isolated readers."""

import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_cochange_resume import windows, wire_digest
from check_shared_window_genesis import config
from check_shared_window_service import wanted
from cochange_checkpoint import AREA, HOST, bind_original
import cochange_query_batch
from cochange_sealed_session import receive, state_wire
from cochange_step_certificate import material
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport, transport
from packed_digit_runs import require
import rank_batch_service as native
from rfc_catalog_query import inclusion_path
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_service as window


ENTRY = Path(__file__).resolve()


def isolated(mode):
    _, trust, _, wasm, mapper, notes = config("go")
    public = json.loads(Path("public-images").read_bytes())
    queries = window.read_questions(codec.decode(Path("query").read_bytes()))
    reply = transport(Path("reply").read_bytes())
    if mode == "raw":
        tag, signature, dates, layout, raw = reply
        require(tag == b"CCraw001" and dates == caps.decode(Path("original-calendar").read_bytes()),
                "wrong original application chronology")
        answers, stats = genesis.read_rows(trust, "ordinary", dates, queries, signature,
                                          genesis.records(raw, layout, dates[-1]), mapper, wasm, notes,
                                          through_terminal=True, transport_batch=256)
        print(json.dumps(dict(answer=wire_digest(answers), returned=sum(map(len, answers)), **stats)))
        return
    if mode == "native":
        actual, _ = native.cold(trust, public[0], Path("verified-host").resolve(), notes, queries, caps.encode(reply))
        print(json.dumps(dict(answer=wire_digest(actual), returned=sum(map(len, actual)))))
        return
    if mode == "held-native":
        tag, signed, proof = reply
        require(tag == b"BIheld01", "wrong held native control")
        held = Path("issued-journal").read_bytes()
        source = bind_original(trust, held, signed, notes)
        answers, _ = native.read(source, queries, proof)
        print(json.dumps(dict(answer=wire_digest(answers), held_bytes=len(held), signed_size=source[2])))
        return
    held = (public[2], Path("issued-journal").read_bytes()) if mode == "held" else None
    ans, stats = receive(trust, *public, Path("verified-host").resolve(), notes, queries, reply, stored=held)
    print(json.dumps(dict(answer=wire_digest(ans), **stats)))


def run(*, exhaustive=False):
    source, archive, tail, original, expected, _, _, _ = material(4)
    folder = AREA / "go20-144"
    proof = folder / "continued.receipt"
    images = [source.images["ordinary"], (AREA / "approved.id").read_text().strip(),
              (AREA / "continuation.id").read_text().strip()]
    journal = verified_journal(HOST, images[-1], proof)
    require(journal == expected, "wrong stock continuation seal")
    store, trust, _, wasm, mapper, notes = config("go")
    controls = json.loads((AREA / "detached/checked.json").read_bytes())
    report = {}
    for target in ((4,) if exhaustive else (3, 4)):
        state = archive.states[target]
        queries = source.requests["ordinary"] if exhaustive else windows(source, target)
        ids = sorted({q[0] for q in queries} | {target})
        chosen = {i: source.views["ordinary"][i] for i in ids}
        qwire = codec.encode(window.pack_questions(queries))[0]
        packet = [b"CLcold02", proof.read_bytes(), original, source.signature, state_wire(state),
                  inclusion_path(tail.at(tail.count), target - 3), source.catalogues["ordinary"].prove(ids),
                  cochange_query_batch.build(source, archive, state, chosen, queries)]
        expected_answer = wire_digest(wanted(source, queries))
        out = dict(covered=state.size, requests=len(queries), query_bytes=len(qwire), methods={})
        for key in (() if exhaustive else ("cold-less", "held-less", "native", "raw")):
            comp = controls[str(target)]["reports"][key]
            require(comp["digest"] == expected_answer, "different original baseline requests")
            out["methods"][key] = comp["bytes"]
        native_program, _ = native.build(source, queries)
        for mode in (("cold", "held", "held-native", "native", "raw") if exhaustive else ("cold", "held", "held-native")):
            wrap = packet.copy()
            if mode == "held":
                wrap[1] = b""
            elif mode == "held-native":
                wrap = [b"BIheld01", source.signature, native_program]
            elif mode == "native":
                wrap = [b"RBcold01", source.receipts["ordinary"].read_bytes(), source.signature, native_program]
            wire = ((AREA / "detached" / str(target) / "raw").read_bytes()
                    if mode == "raw" else best_transport(wrap)[0])
            (folder / (("all-" if exhaustive else "") + f"{state.size}.{mode}")).write_bytes(wire)
            with TemporaryDirectory() as tmp:
                cut = Path(tmp)
                for asset in (store / "trust", notes, *((wasm, mapper) if mode == "raw" else ())):
                    dest = cut / asset
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.symlink_to(asset.resolve(strict=True))
                (cut / "verified-host").symlink_to(HOST)
                (cut / "public-images").write_text(json.dumps(images))
                (cut / "query").write_bytes(qwire)
                (cut / "reply").write_bytes(wire)
                if mode in ("held", "held-native"):
                    (cut / "issued-journal").write_bytes(journal if mode == "held" else original)
                elif mode == "raw":
                    (cut / "original-calendar").write_bytes(caps.encode([v.size for v in source.views["ordinary"][1:]]))
                env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
                env.pop("RISC0_DEV_MODE", None)
                check = subprocess.run([sys.executable, ENTRY, mode], cwd=cut, env=env, capture_output=True)
                if check.returncode:
                    raise RuntimeError(check.stderr.decode())
                actual = json.loads(check.stdout)
                require(actual["answer"] == expected_answer, "detached reader changed a genuine historical answer")
                out[mode] = actual
                out["methods"][mode] = len(wire)
        if exhaustive:
            report[target] = out
            print(target, out["methods"], flush=True)
            continue
        failures = []
        def reject(label, incoming, qs=queries, pins=images):
            try:
                receive(trust, *pins, HOST, notes, qs, incoming, stored=(images[2], journal))
            except (ValueError, AssertionError, IndexError):
                failures.append(label)
            else:
                raise AssertionError(label)
        held = deepcopy(packet)
        held[1] = b""
        p = deepcopy(held); p[2] = bytes(len(p[2])); reject("unbound original BI journal", p)
        p = deepcopy(held); p[4][3] = bytes(32); reject("different earlier sparse continuation", p)
        p = deepcopy(held); p[5] = [bytes(32)]; reject("wrong certified sibling", p)
        q = deepcopy(queries); q[-1][2] = bytes(32); reject("wrong originally pinned raw head", held, q)
        q = deepcopy(queries); q[-1][-1] = bytes(32); reject("wrong original directory pin", held, q)
        reject("unapproved old source program", held, pins=[images[0], "00"*32, images[2]])
        reject("wrong cached continuation program", held, pins=[images[0], images[1], "00"*32])
        p = deepcopy(held); decoded = caps.decode(p[-1])
        positive = next(i for i, g in enumerate(decoded[1]) if g is not None)
        decoded[1][positive] = None; p[-1] = caps.encode(decoded); reject("hidden registered key", p)
        out["rejected"] = failures
        report[target] = out
        print(target, out["methods"], flush=True)
    name = "all-detached.json" if exhaustive else "detached.json"
    (folder / name).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", choices=("test", "all", "cold", "held", "held-native", "raw", "native"),
                        default="test")
    mode = parser.parse_args().mode
    run(exhaustive=mode == "all") if mode in ("test", "all") else isolated(mode)
