"""Replay the same original app publications and raw-key queries through independently verified RV traces."""

import argparse
from base64 import b64decode
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as cold
from detached_graph_read import signed_link
import external_prefix_caps as caps
import external_vm_prefix as vm
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency
import scoped_vm_service as scoped
import scoped_vm_wire as wire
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


def original_heads(args, sample, states):
    obj = json.loads(args.corpus.read_bytes())
    signed = obj["SignedHead"] if args.ct_log else b64decode(obj["SignedHead"], validate=True)
    links = [[b64decode(v, validate=True) for v in obj.get(field, ())]
             for field in ("ToHead", "ToPinned", "AfterPinned")]
    sample_head = sample.tree.at(sample.end)
    sizes = []
    for state in states:
        packet = caps.encode([signed, sample.end, sample_head.root,
                              consistency_path(sample_head, state.size), *links])
        size, root = signed_link(args.ct_log or "sum.golang.org", caps.decode(packet), state, args.verifier)
        sizes.append(len(packet))
    return dict(signed_size=size, signed_root=root.hex(), verified_sample_size=sample.end,
                verified_sample_root=sample_head.root.hex(), signed_link_bytes=sizes)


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
    return dict(origin=origin.decode(), **original_heads(args, sample, states),
                source_image=profiles["source"].proof_image.hex(), directory_image=profiles["directory"].proof_image.hex(),
                verifier_sha256=sha256(args.host.read_bytes()).hexdigest(),
                initial_public_abi_bytes={k: p.path.stat().st_size for k, p in profiles.items()},
                policy=policy_id.hex(), mode=args.mode, po2=args.po2, releases=args.cuts, boot=boot.root.hex(),
                views=[s.encode().hex() for s in states], queries=query_all(args, sample, policy_id, states), frames=costs)


def baseline_readers(args, stack, profiles):
    return {role: stack.enter_context(scoped.native_checker(args.host, p, args.po2, "check"))
            for role, p in profiles.items()}


def baseline_frame(_args, folder, _name, _profile, pre, expected_exit, check):
    return scoped.absolute_frame(folder, pre, expected_exit, check)


def build(args):
    args.output.mkdir(parents=True, exist_ok=True)
    profiles = pins(args)
    for role, trace in (("source", f"boot-{args.case}-trace"), ("directory", f"portable-dir-{args.case}")):
        with scoped.native_checker(args.host, profiles[role], args.po2, "scope-check") as replay:
            for i in range(len(args.cuts) + (role == "source")):
                wire.build_files(args.artifacts / trace / str(i), args.output / f"{role}-{i}",
                                 profiles[role], args.po2, args.host, replay)


def build_groups(args):
    import scoped_vm_groups as groups
    profiles = pins(args)
    for role, trace in (("source", f"boot-{args.case}-trace"), ("directory", f"portable-dir-{args.case}")):
        for i in range(len(args.cuts) + (role == "source")):
            groups.prepare(args.output / f"{role}-{i}", args.artifacts / trace / str(i), profiles[role],
                           args.po2, args.max_cycles, args.max_pages)


def build_absolute(args):
    import scoped_vm_absolute as absolute
    for role, trace in (("source", f"boot-{args.case}-trace"), ("directory", f"portable-dir-{args.case}")):
        for i in range(len(args.cuts) + (role == "source")):
            absolute.prepare(args.output / f"{role}-{i}", args.artifacts / trace / str(i), args.po2)


def build_group_anchors(args):
    import scoped_vm_group_anchors as anchors
    for role, trace in (("source", f"boot-{args.case}-trace"), ("directory", f"portable-dir-{args.case}")):
        for i in range(len(args.cuts) + (role == "source")):
            anchors.prepare(args.output / f"{role}-{i}", args.artifacts / trace / str(i), args.po2, args.host)


def build_fragments(args):
    import scoped_vm_fragment_closure as fragments
    profiles = pins(args)
    for role, profile in profiles.items():
        for i in range(len(args.cuts) + (role == "source")):
            fragments.prepare(args.output/f"{role}-{i}", profile, args.po2)


def build_priced(args):
    import scoped_vm_fragment_closure as fragments
    import scoped_vm_group_anchors as anchors
    import scoped_vm_groups as groups
    profiles = pins(args)
    choices = json.loads(args.schedules.read_bytes())
    require(type(choices) is dict, "expected a schedule by original role and frame")
    for role, trace in (("source", f"boot-{args.case}-trace"), ("directory", f"portable-dir-{args.case}")):
        for i in range(len(args.cuts) + (role == "source")):
            name = f"{role}-{i}"
            dest = args.output/name
            catalog = json.loads((dest/"partitions.json").read_bytes())
            cuts = choices.pop(name, catalog["cuts"]["planned"])
            groups.prepare(dest, args.artifacts/trace/str(i), profiles[role], args.po2,
                           args.max_cycles,args.max_pages,requested_cuts=cuts)
            anchors.prepare(dest,args.artifacts/trace/str(i),args.po2,args.host,labels=("priced",))
            fragments.prepare(dest,profiles[role],args.po2,labels=("priced",))
    require(not choices,"schedule names a nonexistent original publication")


def scoped_readers(args, stack, profiles):
    if args.action == "flat" or args.action.startswith(("group-", "anchors-", "pooled-", "fragments-", "stream-", "workers-")):
        return dict.fromkeys(profiles)
    if args.action in ("mixed-masked","mixed-fixed","mixed-joined"):
        import scoped_vm_mixed as mixed
        def checked(profile):
            replay = stack.enter_context(scoped.native_checker(args.host,profile,args.po2,"scope-check-safe"))
            return lambda data: mixed.safe(replay(data))
        return {role: checked(profile) for role,profile in profiles.items()}
    action = "scope-check" if args.action in ("scoped", "strict-seals") else "scope-check-cover"
    return {role: stack.enter_context(scoped.native_checker(args.host, p, args.po2, action))
            for role, p in profiles.items()}


def genesis_readers(args, stack, _profiles):
    program = args.artifacts / "built-portable"
    return {role: stack.enter_context(scoped.framed_checker([args.host, "scope-genesis", program / binary,
                                                             str(args.po2), kind]))
            for role, binary, kind in (("source", "policy.bin", "pause"),
                                       ("directory", "checkpoint_portable.bin", "halt"))}


def genesis_frame(args, _unused_trace, name, profile, pre, expected_exit, check):
    role, index = name.split("-")
    files = args.artifacts / ("frames-" + args.case)
    stem = files / "boot" if name == "source-0" else files / str(int(index) - (role == "source")) / role
    data, journal = stem.with_suffix(".input").read_bytes(), stem.with_suffix(".journal").read_bytes()
    # Full sequential verifier has the pinned original program and all earlier frame inputs.
    record = args.output / name / "genesis.rv"
    record.parent.mkdir(exist_ok=True)
    record.write_bytes(b"RVfull01" + wire.field(data) + wire.field(journal))
    with record.open("rb") as packet:
        require(wire.take(packet, 8) == b"RVfull01", "wrong fully stateful input codec")
        private = wire.read_field(packet, (1 << 32) - 1)
        public = wire.read_field(packet, 1024)
        require(not packet.read(1), "trailing complete replay inputs")
    info = check(private)
    require(info["pre"] == pre.hex() and info["profile"] == profile.abi.hex()
            and info["image"] == profile.proof_image.hex() and info["po2"] == args.po2
            and info["before"] == scoped.ZERO_PORT and info["after"]["offset"] == len(private)
            and info["input_size"] == len(private) and info["exit"] == expected_exit
            and info["output"] == vm.output_digest(public).hex(), "different full-program release")
    costs = {k: info[k] for k in ("cycles", "paging", "segments")}
    if "pages" in info:
        costs["page_visits"] = info["pages"]
    return scoped.Frame(info, public, dict(costs, wire_bytes=record.stat().st_size,
                                          private_bytes=len(private), journal_bytes=len(public)))


def read_packet(args, _unused_folder, name, profile, pre, expected_exit, check):
    if args.action.startswith("workers-"):
        import scoped_vm_worker_rows as workers
        require(args.streamed_anchor,"provide the native streaming coordinator")
        return workers.verify_pair(args.output/name,args.action.removeprefix("workers-"),profile,args.po2,pre,
                                   expected_exit,args.host,args.streamed_anchor,args.max_cycles,args.max_pages)
    if args.action in ("mixed-masked","mixed-fixed","mixed-joined") and name == args.sealed_frame:
        import scoped_vm_mixed as mixed
        return mixed.check(args.output/name/(args.action + ".rv"),profile,args.po2,pre,expected_exit,check,
                           args.host,args.masked,args.native_quilt,fixed=args.action != "mixed-masked",
                           joined=args.action == "mixed-joined")
    if args.action in ("mixed-masked","mixed-fixed","mixed-joined"):
        scratch = [0]*4
        def monitored(packet):
            checked = check(packet)
            for i,v in enumerate(checked["schedule_scratch"]):
                scratch[i] += v
            return checked
        frame = wire.check_frame(args.output/name/"scoped.rv", wire.SCOPED, profile, args.po2,
                                 pre, expected_exit, args.host, monitored)
        return scoped.Frame(frame.statement, frame.journal,
                            dict(frame.costs, scratch=scratch, scratch_checked_segments=frame.costs["segments"]))
    if args.action == "strict-seals" and name == args.sealed_frame:
        import scoped_vm_seals as seals
        return seals.read(args.output/name/"sealed.rv", profile, args.po2, pre, expected_exit,
                          check, args.masked, args.native_quilt)
    if args.action == "shared-absolute":
        import scoped_vm_absolute as absolute
        return absolute.verify_pair(args.output / name, args.po2, pre, expected_exit, check, args.max_cycles, args.max_pages)
    if args.action.startswith("anchors-"):
        import scoped_vm_group_anchors as anchors
        return anchors.verify_pair(args.output / name, args.action.removeprefix("anchors-"), profile, args.po2,
                                   pre, expected_exit, args.host, args.max_cycles, args.max_pages)
    if args.action.startswith("pooled-"):
        import scoped_vm_groups as groups
        return groups.verify_pair(args.output / name, args.action.removeprefix("pooled-"), profile, args.po2,
                                  pre, expected_exit, args.host, args.max_cycles, args.max_pages, pooled=True)
    if args.action.startswith("fragments-"):
        import scoped_vm_groups as groups
        return groups.verify_pair(args.output / name, args.action.removeprefix("fragments-"), profile, args.po2,
                                  pre, expected_exit, args.host, args.max_cycles, args.max_pages,
                                  pooled=True, fragment_closure=True)
    if args.action.startswith("stream-"):
        import scoped_vm_groups as groups
        require(args.streamed_anchor, "provide the streamed native anchor executable")
        return groups.verify_pair(args.output / name, args.action.removeprefix("stream-"), profile, args.po2,
                                  pre, expected_exit, args.host, args.max_cycles, args.max_pages,
                                  pooled=True, fragment_closure=True, streaming_host=args.streamed_anchor)
    if args.action.startswith("group-"):
        import scoped_vm_groups as groups
        return groups.verify_pair(args.output / name, args.action.removeprefix("group-"), profile, args.po2,
                                  pre, expected_exit, args.host, args.max_cycles, args.max_pages)
    if args.action == "flat":
        return wire.persistent_flat(args.output / name / "flat.rv", profile, args.po2, pre,
                                    expected_exit, args.host)
    codec = wire.SCOPED if args.action in ("scoped", "strict-seals") else wire.FLAT
    filename = "scoped.rv" if codec == wire.SCOPED else "flat.rv"
    return wire.check_frame(args.output / name / filename, codec, profile,
                            args.po2, pre, expected_exit, args.host, check)


def compare(result, control):
    for key in ("origin", "signed_size", "signed_root", "verified_sample_size", "verified_sample_root",
                "signed_link_bytes", "source_image", "directory_image", "policy",
                "mode", "po2", "releases", "boot", "views", "queries"):
        require(result[key] == control[key], f"different original service result for {key}")
    for name, frame in result["frames"].items():
        for key in (k for k in ("segments", "cycles", "paging", "page_visits") if k in frame):
            require(frame[key] == control["frames"][name][key], f"different {key} for frame {name}")


def negative_checks(args):
    profiles = pins(args)
    profile = profiles["directory"]
    failures = []

    def reject(label, action):
        try:
            action()
        except ValueError:
            failures.append(label)
        else:
            raise AssertionError(f"accepted changed RV evidence: {label}")

    with TemporaryDirectory() as folder:
        dst = Path(folder) / "changed"
        for name, codec, native in (("scoped", wire.SCOPED, "scope-check"), ("flat", wire.FLAT, "scope-check-cover")):
            good = (args.output / "directory-0" / (name + ".rv")).read_bytes()
            with scoped.native_checker(args.host, profile, args.po2, native) as check:
                def test(label, body, pre=profile.root):
                    dst.write_bytes(body)
                    reject(name + "-" + label, lambda: wire.check_frame(dst, codec, profile, args.po2, pre, "halt",
                                                                         args.host, check))
                test("different-start", good, bytes(32))
                test("different-end", good[:12] + bytes(32) + good[44:])
                test("changed-journal", good[:48] + bytes([good[48] ^ 1]) + good[49:])
                test("extra-bytes", good + b"x")
                test("truncated-union-or-private-tape", good[:-1])
        with scoped.native_checker(args.host, profiles["source"], args.po2, "scope-check") as check:
            control = json.loads((args.output / "baseline.json").read_bytes())
            pre = bytes.fromhex(control["boot"])
            data = (args.output / "source-1" / "scoped.rv").read_bytes()
            stream = BytesIO(data)
            wire.take(stream, 8)
            assert wire.number(stream) >= 2
            wire.take(stream, 32)
            wire.read_field(stream, 1024)
            wire.take(stream, 32 * wire.number(stream))
            prefix = stream.tell()
            first, second = (wire.read_field(stream, len(data)) for _ in range(2))
            dst.write_bytes(data[:prefix] + wire.field(second) + wire.field(first) + data[stream.tell():])
            reject("real-source-reordered-before-join", lambda: wire.check_frame(dst, wire.SCOPED, profiles["source"],
                                                                                  args.po2, pre, "pause", args.host, check))
    return dict(rejected=failures)


def summarize(out):
    reports = {name: json.loads((out / (name + ".json")).read_bytes()) for name in ("baseline", "scoped", "flat")}
    if (out / "genesis.json").exists():
        reports["genesis"] = json.loads((out / "genesis.json").read_bytes())
    control = reports["baseline"]
    for name, result in reports.items():
        if name != "baseline":
            compare(result, control)
    frames, cold = {}, {name: [] for name in reports}
    for role in control["frames"]:
        old, tree, flat = (reports[name]["frames"][role] for name in ("baseline", "scoped", "flat"))
        union = tree["anchor"]["pages"]
        require(all(tree["anchor"][k] == flat["anchor"][k]
                    for k in ("pages", "siblings", "changed_pages", "old_forks", "changed_forks")),
                "different native frame boundary costs")
        # The signed checkpoints, native frontier, journal and private input bytes are common.
        visits = tree["page_visits"] - union
        detail = dict(segment_metadata=24*tree["segments"], repeated_page_bytes=1036*visits,
                      distinct_page_metadata_and_disclosure=45*union,
                      union_changed_values=32*tree["anchor"]["changed_pages"], stitch_fields=tree["join_witness_bytes"])
        require(sum(detail.values()) == tree["wire_bytes"] - flat["wire_bytes"],
                "scoped/flat accounting disagrees with transmitted files")
        frames[role] = dict(wire={name: reports[name]["frames"][role]["wire_bytes"] for name in reports},
                            excess_over_flat=detail, old_native_forks=old["old_forks"] + old["changed_forks"],
                            union_native_forks=tree["anchor"]["old_forks"] + tree["anchor"]["changed_forks"],
                            tree_branch_hashes={kind: tree[kind]["hashes"] for kind in
                                                ("leaf_work", "join_work", "disclosure_work")})
    for name in reports:
        total = frames["source-0"]["wire"][name]
        for i, link in enumerate(control["signed_link_bytes"]):
            total += frames[f"source-{i+1}"]["wire"][name] + frames[f"directory-{i}"]["wire"][name] + link
            cold[name].append(total)
    queries = control["queries"]["releases"]
    return dict(signed_size=control["signed_size"], verified_sample_size=control["verified_sample_size"],
                semantic_publications=control["releases"], frames=frames, cumulative_cold_witness_and_signed_links=cold,
                independently_cold_all_queries_bytes={name: sum(f*q["queries"] + q["bytes"]
                                                           for f, q in zip(cold[name], queries, strict=True))
                                                     for name in reports},
                output_bytes=sum(q["output_bytes"] for q in queries), query_responses=sum(q["queries"] for q in queries))


def group_summary(out):
    reports = {kind: json.loads((out / f"group-{kind}.json").read_bytes())
               for kind in ("planned", "greedy", "singleton", "whole")}
    control = json.loads((out / "baseline.json").read_bytes())
    legacy = out / "shared-absolute.json"
    if legacy.exists():
        reports["shared-absolute"] = json.loads(legacy.read_bytes())
    if (out/"group-priced.json").exists():
        reports["priced"] = json.loads((out/"group-priced.json").read_bytes())
    for kind in ("planned", "greedy", "singleton", "whole", "priced"):
        path = out / f"anchors-{kind}.json"
        if path.exists():
            anchored = json.loads(path.read_bytes())
            for group, a in anchored["frames"].items():
                partial = reports[kind]["frames"][group]
                gap = 32*partial["anchor"]["siblings"] + partial["ending_disclosure_and_stitch_bytes"] - a["native_reference_bytes"]
                require(all(partial[k] == a[k] for k in ("groups","peak_pages","peak_cycles","fits_budget","group_initial_page_reads"))
                        and gap == partial["wire_bytes"] - a["wire_bytes"] == partial["version_wire_bytes"] - a["version_wire_bytes"],
                        "costs do not match across the same native worker partition")
            reports["absolute-" + kind] = anchored
        path = out / f"pooled-{kind}.json"
        if path.exists():
            result = json.loads(path.read_bytes())
            for group, packed in result["frames"].items():
                partial = reports[kind]["frames"][group]
                outer = (out/group/"anchored-whole.refs").stat().st_size
                adjustment = outer-32*partial["anchor"]["siblings"]
                require(all(packed[k] == partial[k] for k in ("groups","peak_pages","peak_cycles","anchor"))
                        and packed["wire_bytes"]-partial["wire_bytes"] == adjustment
                        and packed["version_wire_bytes"]-partial["version_wire_bytes"] == adjustment,
                        "pooled native outer authentication changed the worker inputs")
                other = reports.get("absolute-" + kind)
                if other:
                    native = other["frames"][group]
                    require(packed["wire_bytes"]-native["wire_bytes"] ==
                            packed["ending_disclosure_and_stitch_bytes"]+outer-native["native_reference_bytes"],
                            "inconsistent like-for-like grouped proof comparison")
            reports["pooled-" + kind] = result
        path = out / f"fragments-{kind}.json"
        if path.exists():
            fragmented = json.loads(path.read_bytes())
            for group, f in fragmented["frames"].items():
                native = reports.get("absolute-" + kind)
                outer = (out/group/"anchored-whole.refs").stat().st_size
                if native:
                    v = native["frames"][group]
                    require(f["wire_bytes"]-v["wire_bytes"] == f["ending_disclosure_and_stitch_bytes"]+outer-v["native_reference_bytes"]
                            and f["fits_budget"] == v["fits_budget"], "different fragment/native worker comparison")
            reports["fragments-" + kind] = fragmented
        path = out / f"stream-{kind}.json"
        if path.exists():
            streamed = json.loads(path.read_bytes())
            if "fragments-" + kind in reports:
                for label, frame in streamed["frames"].items():
                    prior = reports["fragments-" + kind]["frames"][label]
                    require(frame["anchor"] == prior["anchor"] and frame["wire_bytes"] == prior["wire_bytes"]
                            and frame["version_wire_bytes"] == prior["version_wire_bytes"]
                            and frame["maximum_pending_intervals"] <= 23 and frame["native_depth"] == 22,
                            "streaming changed an authenticated result, its wire or the depth bound")
            reports["stream-"+kind] = streamed
        path = out/f"workers-{kind}.json"
        if path.exists():
            workers = json.loads(path.read_bytes())
            for label, work in workers["frames"].items():
                sibling = reports.get("fragments-"+kind, reports.get("stream-"+kind))
                if sibling:
                    prior = sibling["frames"][label]
                    require(prior["wire_bytes"]-work["wire_bytes"] == prior["ending_disclosure_and_stitch_bytes"]
                            and prior["version_wire_bytes"]-work["version_wire_bytes"] == prior["ending_disclosure_and_stitch_bytes"]
                            and all(work[k]==prior[k] for k in ("groups","peak_cycles","peak_pages","anchor")),
                            "different workers or hidden network cost in coordinator control")
            reports["workers-"+kind] = workers
    for result in reports.values():
        compare(result, control)
    totals = {}
    for kind, result in reports.items():
        roles = result["frames"]
        intervals = []
        for i, external_pin in enumerate(result["signed_link_bytes"]):
            release = [roles[f"source-{i+1}"], roles[f"directory-{i}"]]
            intervals.append(dict(original_cut=result["releases"][i], signed_link=external_pin,
                                  groups=sum(g["groups"] for g in release),
                                  content_bytes=sum(g["wire_bytes"] for g in release),
                                  version_bytes=sum(g["version_wire_bytes"] for g in release),
                                  largest_worker_pages=max(g["peak_pages"] for g in release),
                                  largest_worker_cycles=max(g["peak_cycles"] for g in release),
                                  roles_over_budget=sum(not g["fits_budget"] for g in release)))
        boot = roles["source-0"]
        cold = {}
        for name, key in (("content", "wire_bytes"), ("version", "version_wire_bytes")):
            cost = boot[key]
            cold[name] = []
            for row in intervals:
                cost += row[name + "_bytes"] + row["signed_link"]
                cold[name].append(cost)
        totals[kind] = dict(bootstrap_content_bytes=boot["wire_bytes"], bootstrap_version_bytes=boot["version_wire_bytes"],
                            bootstrap_groups=boot["groups"], bootstrap_fits_budget=boot["fits_budget"],
                            publications=intervals, all_cold_bytes=cold)
    return totals


def group_mutations(args):
    import scoped_vm_groups as groups
    profile = pins(args)["source"]
    control = json.loads((args.output / "baseline.json").read_bytes())
    pre = bytes.fromhex(control["boot"])
    path = args.output / "source-1" / "planned-content.rv"
    with groups.reader(path, args.po2) as parsed:
        table = parsed.start
        first_reference = parsed.packet.tell() + 12
        width = parsed.width
        assert parsed.dictionary > 1 and width > 0
    with TemporaryDirectory() as directory:
        target = Path(directory) / "single-packet"
        good = path.read_bytes()
        changed = []
        cases = [("invalid-initial-version", good[:first_reference] + b"\xff"*width + good[first_reference+width:]),
                 ("mutated-page-body", good[:table] + bytes([good[table] ^ 1]) + good[table+1:]),
                 ("trailing-joint-data", good+b"x"), ("changed-public-output", good[:48] + bytes([good[48]^1])+good[49:])]
        for label, packet in cases:
            target.write_bytes(packet)
            try:
                groups.verify(target, profile, args.po2, pre, "pause", args.host, args.max_cycles, args.max_pages)
            except ValueError:
                changed.append(label)
            else:
                raise AssertionError("accepted changed independently supplied group data: " + label)
        if args.streamed_anchor:
            inputs = args.output / "source-1" / "anchored-planned-content.rv"
            footer = args.output / "source-1" / "fragments-planned.closure"
            outer = args.output / "source-1" / "anchored-whole.refs"
            for label, suffix, end in (("stream-extra-disclosure", b"0", None), ("stream-incomplete-disclosure", b"", -1)):
                target.write_bytes(footer.read_bytes()[:end] + suffix)
                try:
                    groups.verify(inputs, profile, args.po2, pre, "pause", args.host, args.max_cycles, args.max_pages,
                                  attachment=(target, outer), fragment_closure=True, streaming_host=args.streamed_anchor)
                except ValueError:
                    changed.append(label)
                else:
                    raise AssertionError("accepted altered streamed closing data")
    return dict(rejected=changed)


def mixed_summary(out):
    control = json.loads((out/"baseline.json").read_bytes())
    results = {}
    kinds = ["mixed-masked","mixed-fixed"]
    if (out/"mixed-joined.json").exists():
        kinds.append("mixed-joined")
    for kind in kinds:
        result = json.loads((out/(kind+".json")).read_bytes())
        compare(result,control)
        selected = [(g,v) for g,v in result["frames"].items() if "guarded_user_splits" in v or "protected_user_intervals" in v]
        require(len(selected)==1,"expected one independently guarded application frame")
        name, frame = selected[0]
        old = control["frames"][name]
        cumulative = []
        wire_bytes = result["frames"]["source-0"]["wire_bytes"]
        for i, link in enumerate(result["signed_link_bytes"]):
            wire_bytes += result["frames"][f"source-{i+1}"]["wire_bytes"] + result["frames"][f"directory-{i}"]["wire_bytes"] + link
            cumulative.append(wire_bytes)
        results[kind] = dict(frame=name, confirmed_raw_query_digest=result["queries"]["transcript"],
                             scratch_checked_fallback_segments=sum(v.get("scratch_checked_segments",v.get("replayed_segments",0))
                                                                   for v in result["frames"].values()),
                             full_cold_release_bytes=cumulative, original_frame_segments=old["segments"],
                             authenticated_user_splits=frame.get("guarded_user_splits"),
                             protected_user_intervals=frame.get("protected_user_intervals"),
                             full_target_frame_bytes=frame["wire_bytes"],
                             strict_host_payload_fields=frame["fallback_scope_fields"],
                             receipt_file_bytes=frame["receipt_files"], native_seal_bytes=frame["native_seal_bytes"],
                             external_dispatch_guard_fields=frame["dispatch_guard_fields"],
                             native_join_attachment=frame["final_attachment"],
                             original_guest_cycles_in_omitted_splits=old["cycles"]-frame["replayed_guest_cycles"],
                             original_paging_in_omitted_splits=old["paging"]-frame["replayed_paging"],
                             actual_verified_fallback_guest_cycles=frame["replayed_guest_cycles"],
                             actual_verified_fallback_paging=frame["replayed_paging"])
    m,f = results["mixed-masked"],results["mixed-fixed"]
    require(all(m[k]==f[k] for k in ("frame","confirmed_raw_query_digest","authenticated_user_splits",
                                     "strict_host_payload_fields","original_guest_cycles_in_omitted_splits",
                                     "original_paging_in_omitted_splits")), "different fallback computations")
    return results


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("baseline", "build", "scoped", "flat", "cover", "genesis", "mutations", "summary",
                                      "build-groups", "group-planned", "group-greedy", "group-singleton", "group-whole",
                                      "group-summary", "group-mutations", "build-absolute", "shared-absolute",
                                      "build-anchors", "anchors-planned", "anchors-greedy", "anchors-singleton", "anchors-whole",
                                      "pooled-planned", "pooled-greedy", "pooled-singleton", "pooled-whole",
                                      "build-fragments", "fragments-planned", "fragments-greedy", "fragments-singleton", "fragments-whole",
                                      "stream-planned", "stream-greedy", "stream-singleton", "stream-whole",
                                      "build-seals", "strict-seals", "seal-mutations", "build-priced", "group-priced",
                                      "anchors-priced", "fragments-priced", "stream-priced", "build-mixed-masked",
                                      "build-mixed-fixed", "mixed-masked", "mixed-fixed", "user-mutations", "fixed-mutations",
                                      "mixed-summary", "build-mixed-joined", "mixed-joined",
                                      "workers-planned", "workers-greedy", "workers-singleton", "workers-whole", "workers-priced",
                                      "joined-mutations"))
    p.add_argument("case", choices=("ct", "go", "counter"))
    for name in ("artifacts", "corpus", "verifier", "reader", "wasm", "host", "output"):
        p.add_argument(name, type=Path)
    p.add_argument("--ct-log", choices=("sabre", "argon"))
    p.add_argument("--po2", type=int, required=True)
    p.add_argument("--mode", type=int, choices=(4, 9), default=9)
    p.add_argument("--cuts", type=int, nargs="+", required=True)
    p.add_argument("--max-cycles", type=int)
    p.add_argument("--max-pages", type=int)
    p.add_argument("--streamed-anchor", type=Path)
    p.add_argument("--sealed-frame")
    p.add_argument("--receipt-prefix", type=Path)
    p.add_argument("--quilt-wire", type=Path)
    p.add_argument("--masked", type=Path)
    p.add_argument("--native-quilt", type=Path)
    p.add_argument("--schedules", type=Path)
    p.add_argument("--pure-first", type=int)
    p.add_argument("--pure-count", type=int)
    p.add_argument("--fixed-guard", type=Path)
    args = p.parse_args()
    if args.max_cycles is None:
        args.max_cycles = 4 << args.po2
    if args.max_pages is None:
        args.max_pages = 1 << (args.po2 - 9)
    if args.action == "build":
        build(args)
        return
    if args.action == "build-groups":
        build_groups(args)
        return
    if args.action == "build-absolute":
        build_absolute(args)
        return
    if args.action == "build-anchors":
        build_group_anchors(args)
        return
    if args.action == "build-fragments":
        build_fragments(args)
        return
    if args.action == "build-priced":
        require(args.schedules is not None,"supply published-frame cut lists")
        build_priced(args)
        return
    if args.action in ("build-seals","strict-seals","seal-mutations"):
        require(args.sealed_frame in {f"{role}-{i}" for role in ("source","directory")
                                      for i in range(len(args.cuts)+(role == "source"))},
                "choose an actual sealed source or directory frame")
        if args.action == "build-seals":
            import scoped_vm_seals as seals
            role, index = args.sealed_frame.split("-")
            trace = f"boot-{args.case}-trace" if role == "source" else f"portable-dir-{args.case}"
            journal = (args.artifacts/trace/index/"journal").read_bytes()
            require(args.quilt_wire and args.receipt_prefix, "provide the quilt and SDK receipt prefix")
            seals.build(args.output / args.sealed_frame, journal, args.quilt_wire, args.receipt_prefix)
            return
        require(args.masked and args.native_quilt, "provide the independent SDK and memory attachment verifiers")
        if args.action == "seal-mutations":
            import scoped_vm_seals as seals
            role, index = args.sealed_frame.split("-")
            profile = pins(args)[role]
            snapshot = json.loads((args.output/"baseline.json").read_bytes())
            start = profile.root
            if role == "source" and int(index):
                start = bytes.fromhex(snapshot["boot"]) if int(index) == 1 else vm.View.decode(
                    bytes.fromhex(snapshot["views"][int(index)-2])).continuation
            with scoped.native_checker(args.host,profile,args.po2,"scope-check") as replay:
                rejected = seals.rejected_variants(args.output/args.sealed_frame/"sealed.rv",profile,args.po2,start,
                                                  "pause" if role == "source" else "halt",replay,args.masked,args.native_quilt)
            (args.output/"seal-mutations.json").write_text(json.dumps(rejected) + "\n")
            print(args.case, "rejected", len(rejected))
            return
    if args.action in ("build-mixed-masked","build-mixed-fixed","build-mixed-joined","mixed-masked","mixed-fixed",
                       "mixed-joined","user-mutations","fixed-mutations","joined-mutations"):
        import scoped_vm_mixed as mixed
        require(args.sealed_frame in {f"{role}-{i}" for role in ("source","directory")
                                      for i in range(len(args.cuts)+(role == "source"))}, "unknown guarded release")
        if args.action.startswith("build-"):
            role,index = args.sealed_frame.split("-")
            trace = f"boot-{args.case}-trace" if role == "source" else f"portable-dir-{args.case}"
            is_fixed = args.action != "build-mixed-masked"
            require(args.pure_first is not None and args.pure_count is not None and
                    (args.fixed_guard if is_fixed else args.receipt_prefix and args.quilt_wire),
                    "supply the selected contiguous guarded run and its native evidence")
            mixed.build(args.output/args.sealed_frame,args.artifacts/trace/index,args.pure_first,args.pure_count,
                        args.receipt_prefix,args.quilt_wire,args.fixed_guard if is_fixed else None,args.host,
                        joined=args.action=="build-mixed-joined")
            return
        require(args.masked and (args.action in ("mixed-fixed","mixed-joined","fixed-mutations","joined-mutations") or args.native_quilt),
                "missing SDK verifiers")
        if args.action in ("user-mutations","fixed-mutations","joined-mutations"):
            role, index = args.sealed_frame.split("-")
            profile = pins(args)[role]
            baseline = json.loads((args.output/"baseline.json").read_bytes())
            before = profile.root
            if role == "source" and int(index):
                before = bytes.fromhex(baseline["boot"]) if int(index) == 1 else vm.View.decode(
                        bytes.fromhex(baseline["views"][int(index)-2])).continuation
            joined = args.action == "joined-mutations"
            fixed = args.action != "user-mutations"
            packet = args.output/args.sealed_frame/("mixed-joined.rv" if joined else "mixed-fixed.rv" if fixed else "mixed-masked.rv")
            failures = []
            with TemporaryDirectory() as tmp, scoped.native_checker(args.host,profile,args.po2,"scope-check-safe") as replay:
                for label, body in mixed.changed_evidence(packet, fixed, joined=joined):
                    dest = Path(tmp)/"changed"
                    dest.write_bytes(body)
                    try:
                        mixed.check(dest,profile,args.po2,before,"pause" if role == "source" else "halt",replay,
                                    args.host,args.masked,args.native_quilt,fixed=fixed,joined=joined)
                    except ValueError:
                        failures.append(label)
                    else:
                        raise AssertionError("accepted malformed guarded source: "+label)
            (args.output/(args.action + ".json")).write_text(json.dumps(failures)+"\n")
            print(args.case, args.action, len(failures))
            return
    if args.action in ("group-summary", "group-mutations"):
        result = group_summary(args.output) if args.action == "group-summary" else group_mutations(args)
        (args.output / (args.action + ".json")).write_text(json.dumps(result, indent=2) + "\n")
        print(args.case, args.action, len(result))
        return
    if args.action == "mutations":
        result = negative_checks(args)
        (args.output / "mutations.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
        return
    if args.action == "summary":
        result = summarize(args.output)
        (args.output / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result["cumulative_cold_witness_and_signed_links"]))
        return
    if args.action == "mixed-summary":
        result = mixed_summary(args.output)
        (args.output/"mixed-summary.json").write_text(json.dumps(result,indent=2)+"\n")
        print(args.case,args.action)
        return
    if args.action == "baseline":
        result = evaluate(args, baseline_readers, baseline_frame)
    elif args.action == "shared-absolute":
        result = evaluate(args, baseline_readers, read_packet)
        compare(result, json.loads((args.output / "baseline.json").read_bytes()))
    elif args.action == "genesis":
        result = evaluate(args, genesis_readers, genesis_frame)
        compare(result, json.loads((args.output / "baseline.json").read_bytes()))
    else:
        result = evaluate(args, scoped_readers, read_packet)
        compare(result, json.loads((args.output / "baseline.json").read_bytes()))
    (args.output / f"{args.action}.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(case=args.case, action=args.action, views=len(result["views"]),
                          queries=sum(q["queries"] for q in result["queries"]["releases"]))))


if __name__ == "__main__":
    main()
