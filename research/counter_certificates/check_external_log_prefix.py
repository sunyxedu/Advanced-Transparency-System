"""Check original raw bytes and the native guest predicate inside externally challenged log prefixes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as cold
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from external_prefix_cache import costs as cache_costs
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from source_public_sample import load


def atom_checker(context, policy_id, mode, native, project):
    def check(span, data):
        fields = caps.decode(data)
        require(type(fields) is list and len(fields) == 4, "invalid log transition witness")
        old, new, raw, tape = fields
        before, after = service.State.decode(old), service.State.decode(new)
        require(boundaries.state_digest(context, before) == span.before and boundaries.state_digest(context, after) == span.after,
                "unbound raw or directory state")
        require(type(raw) is list and 0 < len(raw) == after.size-before.size
                and all(type(row) is bytes for row in raw) and type(tape) is bytes, "wrong raw interval")
        projected = project(raw)
        normalized, _ = manifest.make(policy_id, before.size, raw, projected)
        result = subprocess.run([native], input=normalized.statement()+tape, capture_output=True)
        require(result.returncode == 0 and result.stdout == service.statement(policy_id, mode, before, after),
                "invalid original manifest, raw frontier or directory transition")
    return check


def existing_root(state, signed_size, signed_root, bridge):
    verify_consistency(state.size, signed_size, state.raw, signed_root, bridge)


def original_step(directory, policy_id, raw, projected, stride, *, tree_catalogue=False):
    before = directory.state
    source, nodes = manifest.make(policy_id, before.size, raw, projected,tree_catalogue=tree_catalogue)
    tape, _ = directory.ingest(source, nodes, source.statement(), stride=stride)
    after = directory.state
    data = caps.encode([before.encode(), after.encode(), list(raw), tape])
    return before, after, data


def run(a):
    sample = load(a.corpus.read_bytes(), a.verifier, a.ct_log)
    require(sample.base == 0 and a.cuts and a.cuts[-1] <= sample.end
            and all(x < y for x,y in zip([0]+a.cuts, a.cuts)), "invalid original publication schedule")
    policy_id = sha256(a.wasm.read_bytes()).digest()
    if a.bind_witness:
        require(a.stride in (None, 1), "localizing the canonical directory uses individual original records")
        a.stride = 1
    origin = (a.ct_log or "sum.golang.org").encode()
    context = caps.hashed(b"CAPLOG01", origin, policy_id, bytes([a.mode]),
                          sha256(a.native.read_bytes()).digest(), sha256(a.reader.read_bytes()).digest())
    def fresh_directory():
        return service.Archive(a.mode, policy_id, Random(637), raw_view=(sample.tree, sample.rows))

    def replay(begin, end):
        copy = fresh_directory()
        with policy(a.reader, a.wasm, policy_id) as project:
            for i, stop in enumerate(a.cuts[:end]):
                raw = sample.slice(copy.state.size, stop)
                before, after, data = original_step(copy, policy_id, raw, project(raw), a.stride)
                if i >= begin:
                    yield caps.Span(i, i+1, boundaries.state_digest(context, before), boundaries.state_digest(context, after)), data

    regenerated = replayed = replay_jobs = 0
    def restore(begin, end):
        nonlocal regenerated, replayed, replay_jobs
        regenerated += end-begin
        replayed += end
        replay_jobs += 1
        yield from replay(begin, end)

    directory = fresh_directory()
    initial = boundaries.state_digest(context, service.genesis(a.mode))
    archive = caps.Archive(context, initial, cache_ratio=a.cache_ratio, restore=restore, witness_bound=a.bind_witness)
    labels = []
    retained = []
    states = [service.genesis(a.mode)]
    def boundary_data(writer):
        if a.bind_witness:
            return boundaries.evidence([g.header for g in writer.groups], states, sample.tree)
        return None
    check_data = (lambda headers, data: boundaries.check(context, headers, data)) if a.bind_witness else None
    signed_root = sample.tree.at(sample.end).root
    with policy(a.reader, a.wasm, policy_id) as produce:
        for begin, end in zip([0]+a.cuts, a.cuts):
            raw = sample.slice(begin, end)
            names = produce(raw)
            labels.extend(names)
            _, after, data = original_step(directory, policy_id, raw, names, a.stride)
            archive.append(boundaries.state_digest(context, after), data)
            states.append(after)
            retained.append((after, archive.publish(boundary=boundary_data(archive)),
                             consistency_path(sample.tree.at(sample.end), end)))

    expected = cache_costs(len(retained), a.cache_ratio)
    assert (regenerated, replayed, replay_jobs, len(archive.cached)) == (
        expected.regenerated, expected.replayed, expected.replay_jobs, expected.retained)
    localizations = 0
    if a.bind_witness:
        # A different source-packet schedule computes the same application state at every original cut.
        ref = fresh_directory()
        canonical = {0: ref.state}
        for i, names in enumerate(labels):
            original_step(ref, policy_id, sample.slice(i, i+1), [names], None)
            canonical[i+1] = ref.state
        assert all(canonical[state.size] == state for state in states)
        group_headers = [g.header for g in archive.groups]
        assert boundaries.first_wrong_mapping(check_data(group_headers, boundary_data(archive)), canonical.__getitem__) is None
        for index, changed in enumerate(group_headers):
            altered = list(states)
            p = changed.span.hi
            source = states[p]
            altered[p] = service.State(source.size, source.raw, caps.hashed(b"incorrect directory", source.mapping))
            headers = [caps.Header(caps.Span(h.span.lo, h.span.hi, boundaries.state_digest(context, altered[h.span.lo]),
                                             boundaries.state_digest(context, altered[h.span.hi])), h.early, h.middle)
                       for h in group_headers]
            checked = check_data(headers, boundaries.evidence(headers, altered, sample.tree))
            assert boundaries.first_wrong_mapping(checked, canonical.__getitem__) == index
            localizations += 1
    # The detached reader gets the public pin, its RFC bridge, the state opening
    # and the packet. Access to source rows in sample is reserved for the oracle.
    del archive
    atom_checks = 0
    with policy(a.reader, a.wasm, policy_id) as detached:
        check = atom_checker(context, policy_id, a.mode, a.native, detached)
        for i, (state, packet, bridge) in enumerate(retained, 1):
            got = caps.verify(context, initial, i, packet, check, check_boundaries=check_data)
            require(boundaries.state_digest(context, state) == got, "incorrect verified directory")
            existing_root(state, sample.end, signed_root, bridge)
            atom_checks += i

    keys = sorted({key for row in labels for key in row})
    keys = keys[::max(1, (len(keys)+15)//16)] + [b"never-registered-caps.example."]
    final = retained[-1][0]
    queries = 0
    for pin in sorted({0, *a.cuts, *(n//2 for n in a.cuts)}):
        original = sample.tree.at(pin).root
        for name in keys:
            for lo in {0, pin//2, pin}:
                truth = tuple((i, sample.rows[i]) for i in range(lo, pin) if name in labels[i])
                for latest in (False, True):
                    proof = cold.encode(directory, pin, name, lo, pin, latest)
                    answer = cold.read(directory.p, a.mode, final, pin, original, name, lo, pin, latest, proof)
                    assert answer == (truth[-1:] if latest else truth)
                    queries += 1

    # A newly committed false leaf receives genuine external challenges.
    # Changing the original body while retaining its legitimate directory tape
    # must fail independent source normalization or its RFC binding.
    false = caps.Archive(context, initial, witness_bound=a.bind_witness)
    for span, data in replay(0, len(retained)):
        if span.hi == len(retained):
            old, new, raw, tape = caps.decode(data)
            raw[0] += b"\0"
            data = caps.encode([old, new, raw, tape])
        false.append(span.after, data)
    with policy(a.reader, a.wasm, policy_id) as again:
        try:
            caps.verify(context, initial, len(retained), false.publish(boundary=boundary_data(false)),
                        atom_checker(context, policy_id, a.mode, a.native, again), check_boundaries=check_data)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted changed original data")

    result = dict(origin=origin.decode(), signed_size=sample.signed_size, verified_sample_size=sample.end, records=final.size, mode=a.mode,
                  cuts=a.cuts, full_original_atom_checks=atom_checks, detached_key_queries=queries,
                  changed_original_rejected=True, final_raw=final.raw.hex(), directory=final.mapping.hex(),
                  final_full_disclosure_bytes=len(retained[-1][1]), proof_backend="full disclosure",
                  policy_sha256=policy_id.hex(), context=context.hex(), cache_ratio=a.cache_ratio,
                  regenerated_words=regenerated, replayed_original_atoms=replayed, replay_jobs=replay_jobs,
                  retained_leaf_words=expected.retained, final_packet_sha256=sha256(retained[-1][1]).hexdigest(),
                  witness_commitments=a.bind_witness, localized_wrong_directories=localizations)
    a.output.write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("corpus", "verifier", "reader", "wasm", "native", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--ct-log", choices=("argon", "sabre"))
    parser.add_argument("--mode", type=int, choices=(4, 9), default=9)
    parser.add_argument("--cuts", type=int, nargs="+", required=True)
    parser.add_argument("--stride", type=int)
    parser.add_argument("--cache-ratio", type=int, default=1)
    parser.add_argument("--bind-witness", action="store_true")
    run(parser.parse_args())
