"""Cold historical windows and sparse later publications from one genuinely proved early cohort checkpoint."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cochange_checkpoint import bind, check_state
from cochange_merkle_map import Ref
from cochange_posting_index import State, genesis, read, transition
from ct_semantic_index import verified_journal
from monotone_graph import Reader
from packed_digit_runs import require
import shared_issuance_cover as issued
import shared_manifest_source as carry
from shared_window_service import release


def body(state):
    return [state.epoch, state.size, state.raw, state.chain, state.owners.wire(), state.groups.wire()]


def parse(trust, values):
    require(type(values) is list and len(values) == 6 and all(type(x) is int and 0 <= x < 1 << 64 for x in values[:2])
            and all(type(x) is bytes and len(x) == 32 for x in values[2:4]), "invalid derived state")
    epoch, size, raw, chain, owners, groups = values
    return State(trust.policy, trust.rules().scope, epoch, size, chain, raw, Ref.read(owners), Ref.read(groups))


def receive(trust, approved, native_image, host, notes, reqs, packet, *, stored_journal=None):
    require(type(packet) is list and len(packet) == 10 and packet[0] in (b"CCcold01", b"CLcold01") and reqs,
            "wrong original-source cohort envelope")
    _, receipt, prior, signature, old, target, old_views, transitions, original, proofs = packet
    if stored_journal is None:
        require(type(receipt) is bytes and receipt, "missing proved source")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "cohort.receipt"
            path.write_bytes(receipt)
            log = verified_journal(host, approved, path)
    else:
        require(receipt == b"", "unnecessarily repeated source seal")
        log = stored_journal
    source, seal = bind(trust, native_image, prior, log, signature, notes)
    require(type(old) is int and old == seal[0] and type(target) is int
            and target == max(old, *(q[0] for q in reqs)) and target <= source[1].index,
            "different trusted prior or requested scope")
    ids = sorted({old, target} | {q[0] for q in reqs})
    views, clocks = issued.verify_with_clocks(source, ids, original)
    states = {0: genesis(trust.policy, trust.rules().scope)}
    wanted = {i for i in ids if 0 < i <= old}
    for encoded, path in old_views:
        state = parse(trust, encoded)
        require(state.epoch in wanted, "duplicate or unneeded old certificate opening")
        wanted.remove(state.epoch)
        check_state(seal, state, path)
        require((state.size, state.raw, state.chain) == (views[state.epoch].size, views[state.epoch].raw,
                                                         clocks[state.epoch]), "old source context mismatch")
        states[state.epoch] = state
    require(not wanted and old in states and len(transitions) == target - old, "missing old state or new transition")
    state = states[old]
    portable_less = packet[0] == b"CLcold01"
    if portable_less:
        import ownerless_cochange
        state = ownerless_cochange.State.seed(state)
        states[old] = state
    manifest_bytes = witness_bytes = 0
    import external_prefix_caps as caps
    for value, proof in transitions:
        r = Reader(value)
        require(r.take(8) == carry.TAG, "wrong original normalized group encoding")
        m = carry._payload(r, trust.policy, state.size, r.number(4), r.number(4))
        r.done()
        state = ownerless_cochange.transition(state, m, proof) if portable_less else transition(state, m, proof)
        states[state.epoch] = state
        if state.epoch in views:
            check = views[state.epoch]
            require((state.size, state.raw, state.chain) == (check.size, check.raw, clocks[state.epoch]),
                    "sparse update does not reach actual independently issued predecessor/source")
        manifest_bytes += len(value)
        witness_bytes += len(caps.encode(proof))
    if type(proofs) is bytes:
        import cochange_query_batch
        result, _ = cochange_query_batch.read(states[target], views, reqs, proofs)
    else:
        require(not portable_less and len(reqs) == len(proofs), "wrong number or kind of original key windows")
        result = [read(states[q[0]], states[q[0]].root(), release("ordinary", views[q[0]]), q, p)
                  for q, p in zip(reqs, proofs, strict=True)]
    return result, dict(prior_source_bytes=len(prior), receipt=len(receipt), signed_external_size=source[2],
                        origin_journal_sha256=sha256(prior).hexdigest(), old_cohort_views=len(old_views),
                        original_cut_views=len(ids), checked_changes=len(transitions), manifest_bytes=manifest_bytes,
                        directory_and_posting_transition_bytes=witness_bytes, returned=sum(map(len, result)))
