"""Replay original source frames and check immediate, old-root-only and later-root key windows."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import causal_inventory as causal
from check_causal_inventory import reject
from check_ct_certified_service import policy
from check_static_rsa_vector import read as read_group
from check_versioned_original_source import verified_source
import checkpoint_manifest as manifest
from clocked_crt_openings import ProofSuite as CRTProofSuite
from clocked_crt_vector import Suite as CRTVector
from crt_epoch_registry import PublicSchedule, Registry
from crt_fixed_basis import Table as FixedTable
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import online_page_membership as page_membership
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency
import single_row_history as log
import versioned_slot_log as mapped


def exercise(p, raw, tree, labels, cuts, frames, dense, *, joint=False, page_proofs=False, single=False):
    a = log.Archive(p, tree, [], indexed_discovery=True)
    individual = log.Archive(p, tree, []) if joint else None
    source_reader = p.detached() if isinstance(p.points, CRTVector) else p
    reader = fast = None
    if page_proofs:
        if isinstance(p.points, CRTVector):
            publisher = CRTProofSuite(p.points)
            reader = CRTProofSuite(p.points.detached())
        else:
            publisher = reader = page_membership.ProofSuite(p.points)
        fast = page_membership.Archive(a.points, publisher)
    if fast:
        fast.advance()
    checked = source_reader.initial_cut()
    assert checked == a.cuts[0]
    immediate = []
    for frame, stop in zip(frames, cuts, strict=True):
        start = checked.state.size
        a.records.extend(raw[start:stop])
        new = a.append(frame, labels[start:stop], joint=joint)
        if fast:
            fast.advance()
        if individual is not None:
            individual.records.extend(raw[start:stop])
            assert individual.append(frame, labels[start:stop]) == new
        checked = log.verify_trace(source_reader, checked, frame, a.packets[-1])
        assert checked == new and checked.state.raw == tree.at(stop).root
        key = next((k for group in labels[start:stop] for k in group), b'not-in-this-source')
        answer = a.query(new, key, 0, stop, False)
        if individual is not None:
            assert individual.query(new, key, 0, stop, False) == answer
        want = tuple((i, raw[i]) for i in range(stop) if key in labels[i])
        assert log.read(p, new, stop, tree.at(stop).root, (), key, 0, stop, False, answer) == want
        prepared = a.query(new, key, 0, stop, False, point_index=fast) if fast else None
        if fast:
            assert log.read(p, new, stop, new.state.raw, (), key, 0, stop, False, prepared, page_proofs=reader) == want
        immediate.append((new, key, answer, prepared, want))
    for cut, key, answer, prepared, want in immediate:
        assert a.query(cut, key, 0, cut.state.size, False) == answer
        if fast:
            assert log.read(p, cut, cut.state.size, cut.state.raw, (), key, 0, cut.state.size, False,
                            prepared, page_proofs=reader) == want
    names = sorted({key for group in labels for key in group})[:24] + [b'absent-verified-slot-log.example']
    if not dense:
        names = names[:3] + names[-1:]
    head = a.cuts[-1]
    total = payload = greatest = rows_returned = 0
    sizes_on_wire = [0, 0, 0]
    prepared_wire = [0, 0, 0]
    one_wire, one_prepared = [0, 0, 0], [0, 0, 0]
    output = sha256()
    for i, cut in enumerate(a.cuts):
        past = a.past(i, len(a.cuts) - 1)
        causal.check_past(p, cut, head, past)
        sizes = range(cut.state.size + 1) if dense else sorted({0, cut.state.size // 2, cut.state.size})
        for size in sizes:
            root = tree.at(size).root
            bridge = consistency_path(tree.at(cut.state.size), size)
            later_bridge = consistency_path(tree.at(head.state.size), size)
            for key in names:
                for lo in sorted({0, size // 2, size}):
                    matches = tuple((pos, raw[pos]) for pos in range(lo, size) if key in labels[pos])
                    for latest in (False, True):
                        want = matches[-1:] if latest else matches
                        for k, (target, view, link) in enumerate(((cut, None, bridge), (head, None, later_bridge),
                                                                   (head, cut, bridge))):
                            msg = a.query(target, key, lo, size, latest, at=view)
                            result = log.read(p, target, size, root, link, key, lo, size, latest, msg,
                                              at=view, issuance=past if view else None)
                            assert result == want
                            if single:
                                short = a.query(target,key,lo,size,latest,at=view,single=True)
                                assert log.read(p,target,size,root,link,key,lo,size,latest,short,
                                                at=view,issuance=past if view else None) == want
                                one_wire[k] += len(short)
                            if fast:
                                alternate = a.query(target, key, lo, size, latest, at=view, point_index=fast)
                                assert log.read(p, target, size, root, link, key, lo, size, latest, alternate,
                                                at=view, issuance=past if view else None, page_proofs=reader) == want
                                prepared_wire[k] += len(alternate)
                                if single:
                                    short = a.query(target,key,lo,size,latest,at=view,point_index=fast,single=True)
                                    assert log.read(p,target,size,root,link,key,lo,size,latest,short,
                                                    at=view,issuance=past if view else None,page_proofs=reader) == want
                                    one_prepared[k] += len(short)
                            sizes_on_wire[k] += len(msg)
                            greatest = max(greatest, len(caps.decode(msg)[3]))
                        output.update(caps.encode([i, size, key, lo, latest, want]))
                        total += 1
                        rows_returned += len(want)
                        payload += sum(len(data) for _, data in want)
    # A genuine membership path for a previously retired row cannot certify another consumption.
    rejected_stale = False
    for j, old in enumerate(a.cuts[:-1]):
        fields = caps.decode(a.packets[j])
        packet = caps.decode(fields[0])
        source = packet[1] if joint else packet
        items = next((group for group in source[2] if group), None)
        if not items:
            continue
        item = items[0]
        if joint:
            original_id = caps.decode(item[2])
            if original_id >= old.state.produced:
                continue
            original = a.rows[original_id]
        else:
            original = log.Row.read(item[2], old.state.produced)
        prior = next((row for row, death in zip(a.rows, a.deaths, strict=True) if row.key == original.key
                      and death is not None and death <= old.state.size), None)
        if prior is None:
            continue
        body, death, verified_path = a.opening(old.state, prior.ordinal)
        assert death is not None
        if joint:
            item[2] = caps.encode(prior.ordinal)
            external = [log.Row.read(b, old.state.produced) for b in packet[2]]
            external = [r for r in external if r.ordinal != original.ordinal] + [prior]
            packet[2] = [r.wire() for r in sorted(external, key=lambda r: r.ordinal)]
        else:
            item[2] = body
            item[3][0] = verified_path
        reject(lambda: log.verify(p, old.state, frames[j], caps.encode(packet)))
        rejected_stale = True
        break
    old = a.cuts[0]
    # The checked issuance, rather than a free earlier-state claim, authorizes the earlier lifetime.
    msg = a.query(head, names[-1], 0, 0, True, at=old)
    reject(lambda: log.read(p, head, 0, old.state.raw, (), names[-1], 0, 0, True, msg, at=old, issuance=b'\x80'))
    result = dict(cases_per_mode=total, original_payload_bytes=payload, returned_rows=rows_returned,
                answer_digest=output.hexdigest(), original_query_bytes=sizes_on_wire[0],
                clipped_later_query_bytes=sizes_on_wire[1], original_lifetime_under_later_bytes=sizes_on_wire[2],
                maximum_extra_rank_rows=greatest, immediately_checked_batches=len(immediate),
                rejected_spent_original_at_source=rejected_stale, minted=len(a.rows),
                spent=head.state.consumed, point_edits=head.state.pin.version,
                local_change_records=sum(len(page.changes) for page in a.points.pages.values()),
                physical_pages=len(a.points.pages),
                historic_snapshots=sum(len(page.snapshots)-1 for page in a.points.pages.values()),
                source_transition_bytes=sum(map(len, a.packets)), raw=head.state.raw.hex(), joint_source=joint,
                matched_serial_source_bytes=sum(map(len, individual.packets)) if individual else None)
    if fast:
        message = a.query(head, names[-1], 0, head.state.size, True, point_index=fast)
        reject(lambda: log.read(p, head, head.state.size, head.state.raw, (), names[-1], 0, head.state.size, True, message))
        result['prepared_page_openings'] = dict(original_query_bytes=prepared_wire[0], clipped_bytes=prepared_wire[1],
                                               earlier_lifetime_bytes=prepared_wire[2], compiled_jobs=fast.jobs,
                                               compiled_local_versions=fast.compiled_versions,
                                               compiled_initial_slots=fast.compiled_initial_slots)
        if isinstance(p.points, CRTVector):
            epochs = [epoch for group in fast.pages.values() for epoch in group]
            result['crt_archive'] = dict(detached_reader=reader.suite.registry is None,
                                         table_entries=len(p.points.registry.values), table_root=p.points.reader.root.hex(),
                                         retained_columns=sum(len(e.window.columns) for e in epochs),
                                         retained_lifetimes=sum(len(e.window.intervals) for e in epochs),
                                         retained_epochs=len(epochs))
            if getattr(p.points, 'fixed', None) is not None:
                result['crt_archive']['fixed_parameter_pin'] = p.points.fixed_reader.identity.hex()
                result['crt_archive']['public_basis_entries'] = len(p.points.fixed.bases)
    if single:
        result['one_boundary'] = dict(direct_bytes=one_wire, prepared_bytes=one_prepared)
    return result


def setup(args, group, radix):
    if not (args.crt or args.fixed_crt):
        return None
    registry = Registry(PublicSchedule(group, radix))
    return FixedTable(registry) if args.fixed_crt else registry


def synthetic(args, group, registry):
    key = b'repeated'
    labels = [[], [key], [b'second', key, key], [], [b'middle'], [key], [b'second'], [b'third'], [key], []]
    raw = [caps.encode([i, names]) for i, names in enumerate(labels)]
    tree = Directory(TreeHash, True)
    for row in raw:
        tree.append_leaf(TreeHash.leaf(row))
    p = log.Profile(b'native-test', sha256(b'policy').digest(), sha256(b'initial').digest(),
                    sha256(b'source').digest(), 64, args.radix, args.depth, group, prime_bits=args.prime_bits,
                    crt_registry=registry)
    cuts = [1, 3, 5, 7, 8, 9, 10]
    frames = []
    state, start = p.initial_vm, 0
    for stop in cuts:
        src, _ = manifest.make(p.policy, start, raw[start:stop], labels[start:stop], tree_catalogue=True)
        after = sha256(bytes([stop])).digest()
        frames.append(mapped.SourceFrame(state, after, src.statement()))
        state, start = after, stop
    result = exercise(p, raw, tree, labels, cuts, frames, False, joint=args.joint, page_proofs=args.page_proofs, single=args.single)
    assert result['rejected_spent_original_at_source']
    # A small initial vector fills during a multi-key batch. Rejection must preserve a usable writer.
    small = log.Profile(b'native-test', p.policy, p.initial_vm, sha256(b'source').digest(), 64, 2, 2,
                        group, prime_bits=args.prime_bits, crt_registry=setup(args, group, 2))
    writer = log.Archive(small, tree, raw)
    writer.append(frames[0], labels[:1], joint=args.joint)
    before, physical = writer.cuts[-1], len(writer.points.pages)
    reject(lambda: writer.append(frames[1], labels[1:3], joint=args.joint))
    assert writer.cuts[-1] == before and writer.points.pin == before.state.pin and len(writer.points.pages) == physical
    assert len(writer.rows) == 1 and writer.keys is None and len(writer.packets) == 1
    next_source, _ = manifest.make(p.policy, 1, raw[1:2], labels[1:2], tree_catalogue=True)
    next_frame = mapped.SourceFrame(before.state.continuation, sha256(b'resumed').digest(), next_source.statement())
    assert writer.append(next_frame, labels[1:2], joint=args.joint).state.raw == tree.at(2).root
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--group', type=Path)
    parser.add_argument('--setup-id')
    parser.add_argument('--radix', type=int, default=4)
    parser.add_argument('--depth', type=int, default=2)
    parser.add_argument('--prime-bits', type=int, default=128)
    parser.add_argument('--joint', action='store_true')
    parser.add_argument('--single', action='store_true')
    parser.add_argument('--page-proofs', action='store_true')
    basis = parser.add_mutually_exclusive_group()
    basis.add_argument('--crt', action='store_true')
    basis.add_argument('--fixed-crt', action='store_true')
    for name in ('corpus', 'verifier', 'reader', 'wasm', 'host', 'program', 'trace', 'output'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--ct-log', choices=('sabre', 'argon'))
    parser.add_argument('--cuts', nargs='+', type=int)
    parser.add_argument('--po2', type=int, default=19)
    args = parser.parse_args()
    group = read_group(args.group) if args.group else None
    require(not (args.page_proofs or args.crt or args.fixed_crt) or group is not None, 'page proof suite requires a signed group')
    if group is not None:
        require(group.identity.hex() == args.setup_id, 'wrong signed setup')
    registry = setup(args, group, args.radix)
    if args.corpus:
        sample, signed_size, policy_id, profile, boot, initial, frames, work, origin, source_id = verified_source(args)
        p = log.Profile(origin, policy_id, boot.root, source_id, max(64, args.cuts[-1]), args.radix, args.depth,
                        group, prime_bits=args.prime_bits, crt_registry=registry)
        with policy(args.reader, args.wasm, policy_id) as mapper:
            labels = [mapper([row])[0] for row in sample.rows[:args.cuts[-1]]]
        result = exercise(p, sample.rows, sample.tree, labels, args.cuts, frames, True, joint=args.joint,
                          page_proofs=args.page_proofs, single=args.single)
        for size in (0, *args.cuts):
            verify_consistency(size, sample.end, sample.tree.at(size).root, sample.tree.at(sample.end).root,
                               consistency_path(sample.tree.at(sample.end), size))
        result.update(origin=origin.decode(), original_signed_size=signed_size, authenticated_sample_size=sample.end,
                      original_cuts=args.cuts, source=work, bootstrap=initial, source_image=profile.proof_image.hex())
    else:
        result = synthetic(args, group, registry)
    mode = 'signed-rsa' if group else 'hash'
    if registry is not None:
        mode = 'fixed-crt' if args.fixed_crt else 'rotating-crt'
    result.update(suite=mode,
                  radix=args.radix, depth=args.depth, representative_bits=257 if registry else (args.prime_bits if group else None))
    encoded = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(encoded + '\n')
    print(encoded)


if __name__ == '__main__':
    main()
