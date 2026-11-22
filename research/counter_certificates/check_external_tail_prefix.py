"""Check immediate partial publications against identical prefixes issued on another calendar."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_ct_certified_service import policy
from check_external_log_prefix import atom_checker, existing_root, original_step
import checkpoint_service as service
import compact_checkpoint_query as cold
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
import external_prefix_tail as tail
from rfc_catalog_query import consistency_path
from source_public_sample import load


def run(a):
    sample = load(a.corpus.read_bytes(), a.verifier, a.ct_log)
    assert sample.base == 0 and 1 <= a.stop <= sample.end
    policy_id = sha256(a.wasm.read_bytes()).digest()
    origin = (a.ct_log or "sum.golang.org").encode()
    context = caps.hashed(b"CAPORIG2", origin, policy_id, bytes([a.mode]), a.rows.to_bytes(4, "big"),
                          sha256(a.native.read_bytes()).digest(), sha256(a.reader.read_bytes()).digest())

    def new():
        directory = service.Archive(a.mode, policy_id, Random(637), raw_view=(sample.tree, sample.rows))
        return tail.OriginalArchive(context, directory, a.rows)

    dense, sparse = new(), new()
    initial = boundaries.state_digest(context, dense.rows.base)
    with policy(a.reader, a.wasm, policy_id) as project:
        labels = project(sample.slice(0, a.stop))
    shared = {1, a.stop, *range(7, a.stop+1, 13), *range(max(1,a.stop-2*a.rows), a.stop+1)}
    published = {}
    reference = service.Archive(a.mode, policy_id, Random(637), raw_view=(sample.tree, sample.rows))
    dense_tails = shared_partial = held = 0
    for n, names in enumerate(labels, 1):
        record = sample.rows[n-1]
        dense.append(record, names)
        sparse.append(record, names)
        before = tuple(g.header for g in dense.caps.groups)
        claimed, packet = dense.publish()
        assert before == tuple(g.header for g in dense.caps.groups)
        assert len(dense.states) == len(before)+1
        dense_tails += bool(n % a.rows)
        if n in shared:
            other = sparse.publish()
            assert (claimed, packet) == other
            old = reference.state.size
            _, expected, _ = original_step(reference, policy_id, sample.slice(old,n), labels[old:n], 1)
            assert claimed == expected
            published[n] = claimed, packet
            partial = bool(n % a.rows)
            shared_partial += partial
            if partial and dense.caps.count and dense.caps.count & 1:
                headers = [caps.Header.parse(x) for x in caps.decode(packet)[0]]
                assert headers[-1].span.hi-headers[-1].span.lo == headers[-2].span.hi-headers[-2].span.lo == 1
                held += 1

    signed = sample.tree.at(sample.end).root
    verified = 0
    with policy(a.reader, a.wasm, policy_id) as detached:
        local = atom_checker(context, policy_id, a.mode, a.native, detached)
        for n, (state, wire) in published.items():
            assert tail.verify(context, initial, a.rows, n, wire, local) == boundaries.state_digest(context, state)
            existing_root(state, sample.end, signed, consistency_path(sample.tree.at(sample.end), n))
            verified += 1
        try:
            tail.verify(context, initial, a.rows+1, 1, published[1][1], local)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted a certificate for another canonical block width")

    last = published[a.stop][0]
    keys = sorted({name for group in labels for name in group})
    keys = keys[::max(1,(len(keys)+12)//13)] + [b"absent-tail-certificate.example."]
    queries = 0
    for pin in sorted(shared | {0}):
        root = sample.tree.at(pin).root
        for key in keys:
            begin = pin//3
            truth = tuple((i, sample.rows[i]) for i in range(begin,pin) if key in labels[i])
            for latest in (False, True):
                view = dense.rows.directory
                packet = cold.encode(view, pin, key, begin, pin, latest)
                assert cold.read(view.p, a.mode, last, pin, root, key, begin, pin, latest, packet) == (truth[-1:] if latest else truth)
                queries += 1
    k = dense.caps.count
    sealed = sum(i & -i for i in range(1,k+1))
    naive = sealed + sum(((n//a.rows+1) & -(n//a.rows+1)) for n in range(1,a.stop+1) if n % a.rows)
    result = dict(raw_records=a.stop, original_signed_size=sample.signed_size, verified_sample_size=sample.end, mode=a.mode, block_rows=a.rows,
                  byte_identical_checkpoints=verified, common_partial_checkpoints=shared_partial,
                  repeated_singleton_sizes=held, final_state=last.encode().hex(), detached_queries=queries,
                  complete_middle_atom_reads=sealed, provisional_middle_atom_reads=dense_tails,
                  naive_carry_middle_atom_reads=naive, proof_backend="full disclosure")
    a.output.write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("corpus","verifier","reader","wasm","native","output"):
        p.add_argument(name, type=Path)
    p.add_argument("--ct-log", choices=("argon","sabre"))
    p.add_argument("--stop", type=int, default=128)
    p.add_argument("--rows", type=int, default=8)
    p.add_argument("--mode", type=int, choices=(4,9), default=9)
    run(p.parse_args())
