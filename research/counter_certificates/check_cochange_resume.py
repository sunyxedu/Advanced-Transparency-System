"""Independently read a genuine early cohort certificate and only the required later original source advances."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from check_shared_window_service import wanted
from cochange_checkpoint import AREA, HOST, produce
from cochange_resume_session import body, receive
import cochange_query_batch
import ownerless_cochange
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport, transport
from native_crossover_reader import carriage
from packed_digit_runs import require
import rank_batch_service as direct
from rfc_catalog_query import inclusion_path
import shared_manifest_source as carry
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
import shared_window_service as views
from check_extension_crossover import brotli_bytes


ENTRY = Path(__file__).resolve()


def windows(s, target):
    # This genuine key has postings on both sides of the old raw20 checkpoint.
    key, absent = b"gocloud.dev", b"cochange/never-registered"
    qs = []
    for i, state in enumerate(s.views["ordinary"][:target + 1]):
        end, root, aux = views.release("ordinary", state)
        qs.extend([i, end, root, k, 0, end, latest, aux]
                  for k, latest in [(key, False), (key, True), (absent, False)])
        if end:
            qs.append([i, end - 1, s.tree.at(end - 1).root, key, end - min(6, end), end - 1, True, aux])
    return qs


def wire_digest(answers):
    return sha256(caps.encode([sha256(caps.encode(v)).digest() for v in answers])).hexdigest()


def verify_one(role):
    store, trust, _, wasm, mapper, notes = config("go")
    del store
    native = Path("public.bi").read_text().strip()
    image = Path("public.cohort").read_text().strip()
    host = Path("stock-host").resolve()
    q = views.read_questions(codec.decode(Path("query").read_bytes()))
    wire = Path("answer").read_bytes()
    if role == "native":
        parts = caps.decode(brotli_bytes(wire[4:], compress=False)) if wire.startswith(b"QXbr") else codec.decode(wire)
        tag, receipt, sig, proof = parts
        ans, _ = direct.cold(trust, native, host, notes, q, caps.encode([tag, receipt, caps.decode(sig), proof]))
        stats = dict(receipt=len(receipt))
    elif role == "raw":
        tag, sig, dates, layout, raw = transport(wire)
        require(tag == b"CCraw001" and dates == caps.decode(Path("original-calendar").read_bytes()),
                "different declared original release calendar")
        ans, stats = genesis.read_rows(trust, "ordinary", dates, q, sig, genesis.records(raw, layout, dates[-1]),
                                       mapper, wasm, notes, through_terminal=True, transport_batch=256)
    else:
        args = dict(stored_journal=Path("held-journal").read_bytes()) if role.startswith("held") else {}
        ans, stats = receive(trust, image, native, host, notes, q, transport(wire), **args)
    print(json.dumps(dict(digest=wire_digest(ans), stats=stats)))


def run():
    s, manifests, archive, _, prior, hist, _, _ = produce("go", 2)
    base = AREA / "go20"
    receipt = (base / "cohort.receipt").read_bytes()
    journal = (base / "cohort.verified").read_bytes()
    tail = []
    no_owner = ownerless_cochange.Archive(archive.states[-1], archive.nodes, archive.membership, archive.peaks)
    alternative = []
    for m in manifests[2:]:
        proof, _ = archive.append(m)
        tail.append([carry.encode([m]), proof])
        other, _ = no_owner.append(m, proof[2])
        alternative.append([carry.encode([m]), other])
    rootdir = AREA / "detached"
    rootdir.mkdir(exist_ok=True)
    result = {}
    store, _, _, wasm, mapper, notes = config("go")
    for target in (2, 3, 4):
        dest = rootdir / str(target)
        dest.mkdir(exist_ok=True)
        qs = windows(s, target)
        ids = sorted({q[0] for q in qs} | {2, target})
        old_views = [[body(archive.states[i]), inclusion_path(hist.at(hist.count), i - 1)] for i in ids if 0 < i <= 2]
        proof = [archive.query(s.ordinary, q) for q in qs]
        obj = [b"CCcold01", receipt, prior, s.signature, 2, target, old_views, tail[:target - 2],
               s.catalogues["ordinary"].prove(ids), proof]
        early = archive.states[target]
        dates = [v.size for v in archive.states[1:target + 1]]
        signal = signed.prove(s.trust.origin, s.signature, s.tree, early.size, s.notes)
        held = list(obj)
        held[1] = b""
        options = {"cold": best_transport(obj)[0], "held": best_transport(held)[0]}
        shared = obj.copy()
        selected = {i: s.views["ordinary"][i] for i in ids}
        shared[-1] = cochange_query_batch.build(s, archive, early, selected, qs)
        options["cold-shared"] = best_transport(shared)[0]
        shared_held = shared.copy()
        shared_held[1] = b""
        options["held-shared"] = best_transport(shared_held)[0]
        less = obj.copy()
        less[0] = b"CLcold01"
        less[7] = alternative[:target - 2]
        less[-1] = cochange_query_batch.build(s, no_owner, no_owner.states[target], selected, qs)
        options["cold-less"] = best_transport(less)[0]
        less_held = less.copy()
        less_held[1] = b""
        options["held-less"] = best_transport(less_held)[0]
        native, _ = direct.build(s, qs)
        z, b, _ = carriage([b"RBcold01", s.receipts["ordinary"].read_bytes(), s.signature, native])
        options["native"] = min(z, b, key=len)
        options["raw"] = min((best_transport([b"CCraw001", signal, dates, i, genesis.record_tape(s.raw[:early.size], i)])[0]
                              for i in range(3)), key=len)
        gold = wanted(s, qs)
        expect = wire_digest(gold)
        qwire = codec.encode(views.pack_questions(qs))[0]
        (dest / "query").write_bytes(qwire)
        report = {}
        for mode, data in options.items():
            (dest / mode).write_bytes(data)
            with TemporaryDirectory() as td:
                cut = Path(td)
                for asset in (store / "trust", notes, *((wasm, mapper) if mode == "raw" else ())):
                    new = cut / asset
                    new.parent.mkdir(parents=True, exist_ok=True)
                    new.symlink_to(asset.resolve(strict=True))
                (cut / "stock-host").symlink_to(HOST)
                (cut / "public.bi").write_text(s.images["ordinary"])
                (cut / "public.cohort").write_text((AREA / "approved.id").read_text())
                (cut / "query").write_bytes(qwire)
                (cut / "answer").write_bytes(data)
                if mode == "raw":
                    (cut / "original-calendar").write_bytes(caps.encode(dates))
                elif mode.startswith("held"):
                    (cut / "held-journal").write_bytes(journal)
                env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
                env.pop("RISC0_DEV_MODE", None)
                run = subprocess.run([sys.executable, ENTRY, mode], cwd=cut, env=env, capture_output=True)
                if run.returncode:
                    raise RuntimeError(run.stderr.decode())
                checked = json.loads(run.stdout)
                require(checked["digest"] == expect, "different output from isolated original source")
                report[mode] = dict(bytes=len(data), **checked)
        if target == 4:
            failures = []
            def bad(label, p, question=qs):
                try:
                    receive(s.trust, (AREA / "approved.id").read_text().strip(), s.images["ordinary"], s.host,
                            s.notes, question, p, stored_journal=journal)
                except (ValueError, AssertionError, IndexError):
                    failures.append(label)
                else:
                    raise AssertionError(label)
            def changed(value):
                return bytes([value[0] ^ 1]) + value[1:]
            p = deepcopy(held); p[2] = changed(p[2]); bad("wrong original source journal", p)
            p = deepcopy(held); p[6][1][0][3] = changed(p[6][1][0][3]); bad("stale old continuation", p)
            p = deepcopy(held); p[7][0][0] = changed(p[7][0][0]); bad("different true source manifest", p)
            p = deepcopy(held); p[7].pop(); bad("missing later transition", p)
            p = deepcopy(held); p[7][0][1][-1].append([]); bad("extra adversarial transition node", p)
            q = deepcopy(qs); q[-1][-1] = bytes(32); bad("incorrect original auxiliary pin", held, q)
            p = deepcopy(less_held); program = caps.decode(p[-1])
            j = next(j for j, h in enumerate(program[1]) if h is not None)
            program[1][j] = (program[1][j] + 1) % no_owner.latest.groups.count
            p[-1] = caps.encode(program); bad("unowned alternative group", p)
            p = deepcopy(less_held); program = caps.decode(p[-1]); program[1][j] = None
            p[-1] = caps.encode(program); bad("registered key reported absent", p)
            p = deepcopy(less_held); pos = next(i for i, g in enumerate(p[7][0][1][1]) if g is not None)
            import nested_postings
            import nested_terminal
            op = nested_terminal.Archive().add(nested_postings.Node(manifests[2].rows[pos][1]))
            p[7][0][1][1][pos] = None; p[7][0][1][2][pos] = [[], op.old, op.new]
            bad("existing source key forged as a new birth", p)
            report["rejected"] = failures
        result[target] = dict(requests=len(qs), returned=sum(map(len, gold)), query_bytes=len(qwire),
                              old=20, target=early.size, reports=report)
        print(target, {k: len(v) for k, v in options.items()}, flush=True)
    (rootdir / "checked.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("test","cold","held","cold-shared","held-shared","cold-less","held-less","native","raw"),
                   default="test", nargs="?")
    mode = p.parse_args().mode
    run() if mode == "test" else verify_one(mode)
