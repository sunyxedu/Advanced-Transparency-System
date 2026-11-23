"""Seal a sparse ownerless continuation from an independently verified earlier Go source certificate."""

import argparse
from hashlib import sha256
import json
import os
from struct import pack
import subprocess
from time import monotonic

from build_raw_gap_guest import HOST, SDK
from checkpoint_buffer import compact_ref
from checkpoint_wire import compact_update
from cochange_checkpoint import AREA, build_guest, produce
from cochange_posting_index import State as OwnedState, posting_updates
from compact_history_read import item_from
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import nested_terminal
import ownerless_cochange
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, verify_inclusion


def build():
    build_guest("cochange-continuation", "continuation-guest", "continuation", [
        ("diagnostics/cochange_step_guest.rs", "main.rs"), ("diagnostics/cochange_step_avl.rs", "avl.rs"),
        ("checkpoint_hash.rs", "core.rs"), ("step/src/balance/checkpoint/history.rs", "history.rs")])


def tail_leaf(state):
    return TreeHash.leaf(b"CLhist01" + pack(">Q", state.epoch) + state.root())


def path(directory, epoch):
    return b"".join(inclusion_path(directory.at(directory.count), epoch - 1))


def material(target):
    source, manifests, past, _, original, history, _, expected_old = produce("go", 2)
    seed = past.states[-1]
    require(seed.epoch < target <= len(manifests), "unavailable continuation interval")
    previous_image = (AREA / "approved.id").read_text().strip()
    previous_receipt = AREA / "go20/cohort.receipt"
    previous = verified_journal(HOST, previous_image, previous_receipt)
    require(previous == expected_old, "different licensed old cohort root")
    archive = ownerless_cochange.Archive(seed, past.nodes, past.membership, past.peaks)
    job = bytearray(b"CLnext01" + bytes.fromhex(previous_image) + previous + original)
    job.extend(pack(">Q", seed.size) + seed.raw + seed.chain + seed.owners.wire() + seed.groups.wire())
    job.extend(path(history, seed.epoch))
    job.extend(b"".join(h for _, h in past.peaks))
    job.extend(pack(">I", target - seed.epoch))
    tail = Directory(TreeHash, True)
    steps = []
    for manifest in manifests[seed.epoch:target]:
        witness, counts = archive.append(manifest, posting_updates(past.postings, manifest.rows))
        start = len(job)
        job.extend(pack(">II", manifest.count, len(manifest.rows)) + b"".join(manifest.roots))
        offset = len(job)
        existing = []
        for (key, ref), group, update in zip(manifest.rows, witness[1], witness[2], strict=True):
            job.extend(key.to_bytes(32, "big") + compact_ref(ref))
            start_hint = len(job)
            job.extend(pack(">Q", (1 << 64) - 1 if group is None else group))
            change = nested_terminal.Update(tuple(item_from(v) for v in update[0]), update[1], update[2])
            compact_update(job, change, known=False)
            if group is not None:
                existing.append((start_hint, len(job)))
        after_updates = len(job)
        job.extend(pack(">I", len(witness[-1])))
        for left, key, value, right in witness[-1]:
            job.extend(left + key + pack(">I", len(value)) + value + right)
        tail.append_leaf(tail_leaf(archive.latest))
        steps.append(dict(size=archive.latest.size, **counts, tile_bytes=offset-start-8,
                          keys_and_posting_updates_bytes=after_updates-offset, old_avl_bytes=len(job)-after_updates,
                          frame_offset=start, rows_offset=offset, nodes_offset=after_updates, existing_hints=existing))
    endpoint = source.ordinary.states[target]
    job.extend(endpoint.state.mapping + path(source.ordinary.directory, target))
    claim = b"CLseal01" + bytes.fromhex(previous_image) + previous + pack(">Q", target) + tail.root()
    return source, archive, tail, original, claim, bytes(job), previous_receipt, steps


def run(target, mode):
    source, archive, tail, prior, claim, job, parent, steps = material(target)
    d = AREA / ("go20-" + str(archive.latest.size))
    d.mkdir(exist_ok=True)
    prefix = d / "continued"
    prefix.with_suffix(".job").write_bytes(job)
    prefix.with_suffix(".expected").write_bytes(claim)
    env = {**os.environ, "RISC0_SERVER_PATH": str(SDK / "sdk/r0vm"), "RAYON_NUM_THREADS": "8"}
    env.pop("RISC0_DEV_MODE", None)
    if mode == "execute":
        out = prefix.with_suffix(".executed")
        cmd = [HOST, mode, AREA / "continuation.bin", prefix.with_suffix(".job"), out, parent]
    elif mode == "prove":
        out = prefix.with_suffix(".receipt")
        cmd = [HOST, mode, AREA / "continuation.bin", prefix.with_suffix(".job"), out, "succinct", parent]
    else:
        out = prefix.with_suffix(".verified")
        cmd = [HOST, mode, (AREA / "continuation.id").read_text().strip(), prefix.with_suffix(".receipt"), out]
    first = monotonic()
    check = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if check.returncode:
        raise RuntimeError(check.stdout + check.stderr)
    if mode != "prove":
        require(out.read_bytes() == claim, "sparse guest has a different native checkpoint")
    if mode == "verify":
        states = []
        for epoch in sorted(archive.states):
            item = archive.states[epoch]
            issued = source.ordinary.states[epoch]
            require((item.size, item.raw, item.chain) == (issued.state.size, issued.state.raw, issued.vm),
                    "original source context mismatch")
            if epoch == min(archive.states):
                old = OwnedState(item.policy, item.scope, epoch, item.size, item.chain, item.raw, item.births, item.groups)
                extra = {"seeded_from_owned": old.root().hex()}
            else:
                i = epoch - min(archive.states) - 1
                opening = inclusion_path(tail.at(tail.count), i)
                verify_inclusion(tail.count, i, tail_leaf(item), claim[-32:], tuple(opening))
                extra = {"history_path": [v.hex() for v in opening]}
            states.append(dict(epoch=epoch, raw_size=item.size, raw_root=item.raw.hex(), aux=issued.state.mapping.hex(),
                               continuation=item.chain.hex(), learned_root=item.root().hex(),
                               births=item.births.wire().hex(), groups=item.groups.wire().hex(), **extra))
        payload = dict(program=(AREA / "continuation.id").read_text().strip(),
                       parent_program=(AREA / "approved.id").read_text().strip(), original_program=source.images["ordinary"],
                       receipt_sha256=sha256(prefix.with_suffix(".receipt").read_bytes()).hexdigest(),
                       parent_receipt_sha256=sha256(parent.read_bytes()).hexdigest(), job_sha256=sha256(job).hexdigest(),
                       policy=archive.latest.policy.hex(), scope=archive.latest.scope.hex(),
                       original_journal_sha256=sha256(prior).hexdigest(), signed_size=source.sources["ordinary"][2],
                       signed_root=source.sources["ordinary"][3].hex(), checked_journal=claim.hex(), states=states)
        (d / "provenance.json").write_text(json.dumps(payload, indent=2) + "\n")
    result = dict(mode=mode, stdout=check.stdout.strip(), stderr=check.stderr.strip(), elapsed=monotonic()-first,
                  file_bytes=out.stat().st_size, sha256=sha256(out.read_bytes()).hexdigest(), job_bytes=len(job),
                  original_journal_sha256=sha256(prior).hexdigest(), original_signed_size=source.sources["ordinary"][2],
                  prior_receipt_bytes=parent.stat().st_size, steps=steps)
    (d / (mode + ".json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "execute", "prove", "verify"))
    parser.add_argument("--target", type=int, default=4)
    args = parser.parse_args()
    if args.mode == "build":
        build()
    else:
        run(args.target, args.mode)
