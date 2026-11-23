"""Verify an original endpoint available at the early raw size, then switch to a separately issued successor."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import binary_historical_control as binary
import cochange_checkpoint as checkpoints
import cochange_query_batch
from cochange_posting_index import Archive
import cochange_resume_session as sessions
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from monotone_graph import Reader
import ownerless_cochange
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency, verify_inclusion
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from cochange_sealed_session import parse_state
from cochange_step_certificate import tail_leaf
import shared_issuance_cover as issued
import shared_manifest_source as carry


HELD = b'CHheld02'


def begin(trust, native_image, seed_image, host, notes, epoch, size, packet):
    """Return bytes for trusted local retention. The permitted semantic horizon is an external input."""
    require(type(epoch) is int and type(size) is int and 0 < epoch <= size, 'invalid promised early horizon')
    data = caps.decode(packet)
    require(type(data) is list and data, 'invalid independent birth-state message')
    with TemporaryDirectory() as tmp:
        receipt = Path(tmp)/'receipt'
        if data[0] == b'CHseed01':
            require(len(data) == 6, 'invalid stock cohort source')
            _, proof, original, signed, encoded, opening = data
            receipt.write_bytes(proof)
            statement = verified_journal(host, seed_image, receipt)
            source, bound = checkpoints.bind(trust, native_image, original, statement, signed, notes)
            state = sessions.parse(trust, encoded)
            require(bound[0] == epoch, 'derived checkpoint has a different horizon')
            checkpoints.check_state(bound, state, opening)
            learned_root = bound[1]
        else:
            require(len(data) == 4 and data[0] == b'CHcarry1', 'unknown early source authority')
            _, proof, signed, normalized = data
            receipt.write_bytes(proof)
            origin = carry.authenticate(trust, receipt, host)
            require((origin.epochs, origin.size) == (epoch, size), 'later raw mapper receipt in earlier phase')
            rebuilt = carry.disclose(origin, signed, normalized, notes)
            source = rebuilt.binary
            archive = Archive(trust.policy, trust.rules().scope)
            stamps = Directory(TreeHash, False)
            for manifest in rebuilt.manifests:
                archive.append(manifest)
                state = archive.states[-1]
                stamps.append_leaf(checkpoints.seal_leaf(state.epoch, state))
            learned_root = stamps.root()
    _, original_end, signed_n, signed_root = source
    require((original_end.index, original_end.state.size, state.epoch, state.size) == (epoch, size, epoch, size)
            and original_end.state.raw == state.raw and original_end.vm == state.chain,
            'source had a different semantic terminal or raw authority')
    return caps.encode([HELD, bytes.fromhex(native_image), trust.policy, trust.rules().scope, original_end.wire(),
                        signed_n, signed_root, learned_root, sessions.body(state)])


def open_held(trust, native_image, held_hash, held):
    require(sha256(held).digest() == held_hash, 'historical state disagrees with the retained local anchor')
    prefix = caps.decode(held)
    require(type(prefix) is list and len(prefix) == 9 and
            prefix[:4] == [HELD, bytes.fromhex(native_image), trust.policy, trust.rules().scope], 'different prior scope')
    previous = Reader(prefix[4]); old = binary.Endpoint.parse(previous); previous.done()
    signed_then, old_signed_hash, learned, state_wire = prefix[5:]
    state = ownerless_cochange.State.seed(sessions.parse(trust, state_wire))
    require((old.index, old.state.size, old.state.raw, old.vm) == (state.epoch, state.size, state.raw, state.chain),
            'old context does not match local cohort')
    return old, signed_then, old_signed_hash, learned, state


def origin_extension(source, prefix, paths, requested, native_views):
    old, signed_then, old_signed_hash, _, _ = prefix
    _, last, signed_now, new_signed_hash = source
    require(old.index < last.index and old.state.size < last.state.size, 'different subsequent release range')
    require(type(paths) is list and len(paths) == 3, 'missing operator, issuance or raw extension')
    operator_path, history_path, raw_path = paths
    verify_consistency(signed_then, signed_now, old_signed_hash, new_signed_hash, tuple(operator_path))
    verify_consistency(old.index, last.index, old.history, last.history, tuple(history_path))
    verify_consistency(old.state.size, last.state.size, old.state.raw, last.state.raw, tuple(raw_path))
    selected = sorted({q[0] for q in requested} | {old.index, last.index})
    views, clocks = issued.verify_with_clocks(source, selected, native_views)
    require(views[old.index] == old.state and clocks[old.index] == old.vm, 'later origin changed the saved issuance')
    work = dict(old_size=old.state.size, new_size=last.state.size, old_epoch=old.index,
                new_epoch=last.index, raw_operator_then=signed_then, raw_operator_now=signed_now,
                operator_consistency_words=len(operator_path), raw_consistency_words=len(raw_path),
                issue_consistency_words=len(history_path))
    return views, clocks, work


def resume(trust, native_image, host, notes, held_hash, held, requested, packet):
    """Check each new sparse transition under an independent successor receipt."""
    prefix = open_held(trust, native_image, held_hash, held)
    state = prefix[-1]
    message = caps.decode(packet)
    require(type(message) is list and len(message) == 7 and message[0] == b'CHgrow01' and requested, 'wrong later envelope')
    _, receipt, signed, paths, native_views, steps, queries = message
    with TemporaryDirectory() as tmp:
        file = Path(tmp)/'original.receipt'; file.write_bytes(receipt)
        source = binary.verify_source(trust, native_image, [file], host, signed, notes)
    last = source[1]
    views, clocks, work = origin_extension(source, prefix, paths, requested, native_views)
    require(len(steps) == last.index - state.epoch, 'wrong number of subsequent sparse steps')
    for manifest, witness in steps:
        r = Reader(manifest)
        require(r.take(8) == carry.TAG, 'missing normalized original groups')
        m = carry._payload(r, trust.policy, state.size, r.number(4), r.number(4)); r.done()
        state = ownerless_cochange.transition(state, m, witness)
        if state.epoch in views:
            require((state.size, state.raw, state.chain) == (views[state.epoch].size, views[state.epoch].raw, clocks[state.epoch]),
                    'new semantic history does not open the independently issued source')
    require(state.epoch == last.index and state.chain == last.vm and state.raw == last.state.raw,
            'terminal normalized source mismatch')
    answers, _ = cochange_query_batch.read(state, views, requested, queries)
    return tuple(answers), dict(work, steps=len(steps), learned=state.root().hex())


def resume_sealed(trust, native_image, seed_image, continuation_image, host, notes, held_hash, held, requested, packet):
    """A later resolved tail may refer to the earlier learned root under a separately licensed original."""
    prefix = open_held(trust, native_image, held_hash, held)
    old, _, _, old_learned, _ = prefix
    message = caps.decode(packet)
    require(type(message) is list and len(message) == 9 and message[0] == b'CHlater1' and requested,
            'wrong independently signed historical tail')
    _, new_receipt, original, signed, paths, native_views, encoded, opening, queries = message
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'continuation.receipt'; path.write_bytes(new_receipt)
        rec = Reader(verified_journal(host, continuation_image, path))
    require(rec.take(8) == b'CLseal01' and rec.take(32).hex() == seed_image, 'different approved sparse program')
    source, base = checkpoints.bind(trust, native_image, original, rec.take(176), signed, notes)
    end, root = rec.number(8), rec.take(32); rec.done()
    require(base == (old.index, old_learned), 'later recursively sealed predecessor differs from independently held learned history')
    require(end == source[1].index, 'later source or learned tail has a different terminal')
    views, clocks, work = origin_extension(source, prefix, paths, requested, native_views)
    state = parse_state(trust, encoded)
    require(state.epoch == end and state.size == views[end].size and state.raw == views[end].raw and state.chain == clocks[end],
            'queried learned terminal differs from the new independent original')
    verify_inclusion(end-old.index, end-old.index-1, tail_leaf(state), root, tuple(opening))
    answers, _ = cochange_query_batch.read(state, views, requested, queries)
    return tuple(answers), dict(work, recursive_proof_bytes=len(new_receipt), learned=state.root().hex())


def resume_native(trust, native_image, host, notes, held_hash, held, requested, packet):
    """Apply the same independent temporal checks before answering with the unmodified ordinary directory."""
    import rank_batch_service
    prefix = open_held(trust, native_image, held_hash, held)
    msg = caps.decode(packet)
    require(type(msg) is list and len(msg) == 6 and msg[0] == b'CHplain1' and requested, 'wrong original successor envelope')
    _, proof, signed, paths, extra_views, answer = msg
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'original.receipt'; path.write_bytes(proof)
        source = binary.verify_source(trust, native_image, [path], host, signed, notes)
    requested_epochs = {q[0] for q in requested}
    if extra_views is None:
        require({prefix[0].index, source[1].index} <= requested_epochs, 'missing chronology evidence for the old and new heads')
        fields = caps.decode(answer)
        require(type(fields) is list and len(fields) == 4 and fields[0] in (b'RBviews1',b'RBviews2'), 'invalid original proof')
        extra_views = fields[1]
    _, _, work = origin_extension(source, prefix, paths, requested, extra_views)
    answers, _ = rank_batch_service.read(source, requested, answer)
    return answers, work
