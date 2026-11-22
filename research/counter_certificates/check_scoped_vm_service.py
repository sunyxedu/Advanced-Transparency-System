"""Replay the same original app publications and raw-key queries through independently verified RV traces."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as cold
import external_vm_prefix as vm
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency
import scoped_vm_service as scoped
from source_public_sample import load


def pins(args):
    program = args.artifacts / "built-portable"
    profiles = {}
    for role, name in (("source", "policy.bin"), ("directory", "checkpoint_portable.bin")):
        profile = vm.Profile.prepare(args.host, program / name, args.output / (role + ".abi"))
        require(profile.proof_image.hex() == (program / (role + ".id")).read_text().strip(),
                "wrong externally identified RV deployment")
        profiles[role] = profile
    return profiles


def query_all(args, sample, policy_id, states):
    """Independently run real WASM and check all intervals at every old issuance."""
    reference = service.Archive(args.mode, policy_id, Random(637), raw_view=(sample.tree, sample.rows))
    full_root = sample.tree.at(sample.end).root
    labels, counts, reset_changes = [], [], 0
    answers = sha256()
    with policy(args.reader, args.wasm, policy_id) as original:
        for state in states:
            start, end = reference.state.size, state.size
            records = sample.slice(start, end)
            names = [original([record])[0] for record in records]
            item, rows = manifest.make(policy_id, start, records, names)
            reference.ingest(item, rows, item.statement(), stride=1)
            require(reference.state == state.logical, "verified directory differs from independent original mapper")
            labels.extend(names)
            if args.case == "counter" and start:
                with policy(args.reader, args.wasm, policy_id) as restarted:
                    initial = [restarted([record])[0] for record in records]
                other, _ = manifest.make(policy_id, start, records, initial)
                reset_changes += item.statement() != other.statement()
            verify_consistency(end, sample.end, state.raw, full_root,
                               consistency_path(sample.tree.at(sample.end), end))
            keys = sorted({k for row in labels for k in row}) + [b"absent-scoped-source.example."]
            totals = dict(queries=0, positions=0, bytes=0, output_bytes=0)
            for pin in range(end + 1):
                cut = sample.tree.at(pin)
                for i in range(pin):
                    assert service.read_position(pin, cut.root, i, sample.rows[i], inclusion_path(cut, i)) == sample.rows[i]
                    totals["positions"] += 1
                for key in keys:
                    for hi in range(pin + 1):
                        for lo in range(hi + 1):
                            expected = tuple((i, sample.rows[i]) for i in range(lo, hi) if key in labels[i])
                            for latest in (False, True):
                                packet = cold.encode(reference, pin, key, lo, hi, latest)
                                result = cold.read(reference.p, args.mode, state.logical, pin, cut.root,
                                                   key, lo, hi, latest, packet)
                                assert result == (expected[-1:] if latest else expected)
                                answers.update(pack(">IIII?I", end, pin, lo, hi, latest, len(key)) + key)
                                answers.update(pack(">I", len(result)))
                                for pos, value in result:
                                    answers.update(pack(">II", pos, len(value)) + value)
                                totals["queries"] += 1
                                totals["bytes"] += len(packet)
                                totals["output_bytes"] += sum(len(value) for _, value in result)
            counts.append(totals)
    require(args.case != "counter" or reset_changes, "stateful source is indistinguishable from a restart")
    return dict(releases=counts, transcript=answers.hexdigest(), changed_if_restarted=reset_changes)


def evaluate(args, make_readers, read_frame):
    args.output.mkdir(parents=True, exist_ok=True)
    sample = load(args.corpus.read_bytes(), args.verifier, args.ct_log)
    require(sample.base == 0 and args.cuts and max(args.cuts) <= sample.end, "unavailable original release")
    profiles = pins(args)
    policy_id = sha256(args.wasm.read_bytes()).digest()
    dirs = {"source": args.artifacts / f"boot-{args.case}-trace",
            "directory": args.artifacts / f"portable-dir-{args.case}"}
    origin = (args.ct_log or "sum.golang.org").encode()
    costs, states = {}, []
    with ExitStack() as stack:
        readers = make_readers(args, stack, profiles)
        def check(role, index, root, exit_code):
            name = f"{role}-{index}"
            frame = read_frame(args, dirs[role] / str(index), name, profiles[role], root,
                               exit_code, readers[role])
            costs[name] = frame.costs
            return frame
        frame = check("source", 0, profiles["source"].root, "pause")
        boot = scoped.boot_claim(profiles["source"], policy_id, frame)
        relation = vm.Relation(origin, policy_id, args.mode, profiles["source"], profiles["directory"], args.po2,
                               boot=boot, original_cuts=args.cuts)
        current = relation.empty
        for idx, size in enumerate(args.cuts):
            source = check("source", idx + 1, current.continuation, "pause")
            directory = check("directory", idx, profiles["directory"].root, "halt")
            current = scoped.apply_release(relation, current, source, directory, size)
            states.append(current)
    return dict(origin=origin.decode(), signed_size=sample.end, signed_root=sample.tree.at(sample.end).root.hex(),
                source_image=profiles["source"].proof_image.hex(), directory_image=profiles["directory"].proof_image.hex(),
                policy=policy_id.hex(), mode=args.mode, po2=args.po2, releases=args.cuts, boot=boot.root.hex(),
                views=[s.encode().hex() for s in states], queries=query_all(args, sample, policy_id, states), frames=costs)


def baseline_readers(args, stack, profiles):
    return {role: stack.enter_context(scoped.native_checker(args.host, p, args.po2, "check"))
            for role, p in profiles.items()}


def baseline_frame(_args, folder, _name, _profile, pre, expected_exit, check):
    return scoped.absolute_frame(folder, pre, expected_exit, check)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("baseline",))
    p.add_argument("case", choices=("ct", "go", "counter"))
    for name in ("artifacts", "corpus", "verifier", "reader", "wasm", "host", "output"):
        p.add_argument(name, type=Path)
    p.add_argument("--ct-log", choices=("sabre", "argon"))
    p.add_argument("--po2", type=int, required=True)
    p.add_argument("--mode", type=int, choices=(4, 9), default=9)
    p.add_argument("--cuts", type=int, nargs="+", required=True)
    args = p.parse_args()
    result = evaluate(args, baseline_readers, baseline_frame)
    (args.output / f"{args.action}.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(case=args.case, action=args.action, views=len(result["views"]),
                          queries=sum(q["queries"] for q in result["queries"]["releases"]))))


if __name__ == "__main__":
    main()
