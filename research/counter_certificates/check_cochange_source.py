"""Check the deterministic cohort transitions against genuine original raw issuances and old native windows."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from cochange_merkle_map import EMPTY, Session
import cochange_archive_storage as storage
from cochange_posting_index import Archive, lookup, read, source_step, transition
import ownerless_cochange as less
import external_prefix_caps as caps
import shared_issuance_cover as catalogue
import shared_manifest_source as carry
from shared_window_service import release


AREA = Path("tmp/cochange-source-2026-11-23")
PHYSICAL = Path("tmp/large-original-source-2026-11-22")


def data(case, n):
    s = obtain(case, n)
    manifests = carry.from_binary_job(s.trust, s.ordinary.job()[0])
    receipt = PHYSICAL / case / str(n) / "published" / str(len(manifests)) / "source.receipt"
    original = carry.authenticate(s.trust, receipt, s.host)
    verified = carry.open_frames(original, manifests, s.signature, s.notes)
    for recovered, expected in [(verified.binary, s.sources["ordinary"]), (verified.grouped, s.sources["grouped"])]:
        assert recovered[0].scope == expected[0].scope and recovered[1:] == expected[1:]
    return s, manifests, receipt


def flat_update(store, old, rows):
    session = Session(store=store)
    changes = sorted(rows)
    if all(prior is not None for _, prior, _ in rows):
        root = session.replace(old, changes)
    elif 2 * len(rows) >= old.count:
        complete = dict(session.enumerate(old))
        for k, prior, after in rows:
            assert complete.get(k) == prior
            complete[k] = after
        root = session.build(sorted(complete.items()))
    else:
        root = session.update(old, changes)
    return root, session


def live(roots, nodes, *, groups=False):
    all_nodes = set()
    def visit(root, follow=False):
        if root == EMPTY or root in all_nodes:
            return
        all_nodes.add(root)
        l, _, v, r = nodes[root]
        if follow:
            from cochange_merkle_map import Ref
            visit(Ref.read(v))
        visit(l, follow); visit(r, follow)
    for root in roots:
        if groups:
            visit(root.births if hasattr(root, "births") else root.owners); visit(root.groups, True)
        else:
            visit(root)
    return len(all_nodes)


def run(case, n, complete=False):
    s, manifests, evidence = data(case, n)
    area = AREA / case
    area.mkdir(exist_ok=True, parents=True)
    arc = Archive(s.trust.policy, s.trust.rules().scope)
    reduced = less.Archive(arc.states[0], {}, {}, ())
    linear = {}; simple = EMPTY; full_states = [EMPTY]
    updates = []
    for i, m in enumerate(manifests, 1):
        old = arc.states[-1]
        packet, count = arc.append(m)
        no_owner, reduced_counts = reduced.append(m, packet[2])
        wire = caps.encode(packet)
        (area / f"release-{i}.proof").write_bytes(wire)
        state = transition(old, m, caps.decode(wire))
        assert state == arc.states[-1] and state.raw == s.tree.at(state.size).root and state.chain == s.ordinary.states[i].vm
        rows, _, _, _ = source_step(old, m, packet[2], packet[3])
        simple, baseline = flat_update(linear, simple, rows)
        full_states.append(simple)
        t = Session(store=arc.nodes); f = Session(store=linear)
        assert all(lookup(t, state, k) == f.find(simple, k) for k in arc.membership)
        assert state.groups == reduced.latest.groups
        independent = Session(store=reduced.nodes)
        assert all(less.lookup(independent, reduced.latest, k, reduced.locator.at(k, i)) == f.find(simple, k)
                   for k in arc.membership)
        updates.append(dict(**count, raw=state.size, groups=state.groups.count, keys=state.owners.count,
                            transition_bytes=len(wire), directory_bytes=len(caps.encode(packet[-1])),
                            posting_extension_bytes=len(caps.encode(packet[2])), source_manifest_bytes=len(carry.encode([m])),
                            ownerless_created=reduced_counts["created"], ownerless_opened=reduced_counts["opened"],
                            ownerless_total_step_bytes=len(caps.encode(no_owner)),
                            fixed_order_created=baseline.creations, fixed_order_opened=len(baseline.emitted)))
    checks = {}
    for role in ("ordinary", "grouped"):
        allq = s.requests[role]
        qs = allq if complete else [*allq[::61], *questions(s, role, False), *questions(s, role, True)]
        truth = wanted(s, qs)
        ids = sorted({q[0] for q in qs})
        proof = s.catalogues[role].prove(ids)
        views = catalogue.verify(s.sources[role], ids, proof)
        sizes, native_sizes = [], []
        for q, expected in zip(qs, truth, strict=True):
            v = arc.states[q[0]]
            packet = arc.query(s.ordinary, q)
            assert read(v, v.root(), release(role, views[q[0]]), q, packet) == expected
            sizes.append(len(packet))
            native_sizes.append(len(s.ordinary.query(q[0], q[1], q[3], q[4], q[5], q[6])))
        checks[role] = dict(queries=len(qs), positions=sum(map(len, truth)), separate_bytes=sum(sizes),
                            ordinary_strong_control_separate_bytes=sum(native_sizes),
                            maximum_proof=max(sizes), pinned_native_views_bytes=len(proof))
    result = dict(raw_rows=n, external_signed_head=s.sources["ordinary"][2], genuine_carry_bytes=evidence.stat().st_size,
                  source_disclosure_bytes=len(carry.encode(manifests)), releases=updates, queries=checks,
                  historical_map_nodes=live(arc.states, arc.nodes, groups=True),
                  flat_historical_map_nodes=live(full_states, linear), terminal=arc.states[-1].root().hex(),
                  directory_storage=storage.directory(arc.states, arc.nodes, grouped=True),
                  birth_only_directory=storage.directory(reduced.states.values(), reduced.nodes, grouped=True),
                  birth_only_locator=storage.locator(reduced.locator, len(manifests)),
                  flat_storage=storage.directory(full_states, linear, grouped=False),
                  common_read_storage=storage.shared_original(s))
    (area / ("all.json" if complete else "sample.json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "releases"}))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case", choices=("go", "sabre"))
    p.add_argument("--all", action="store_true")
    a = p.parse_args()
    run(a.case, 144 if a.case == "go" else 464, a.all)
