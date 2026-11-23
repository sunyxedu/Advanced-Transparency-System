"""Check a previously issued native query using one sealed birth-set update and one historical state opening."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cochange_checkpoint import bind
from cochange_merkle_map import Ref
import cochange_query_batch
from cochange_step_certificate import tail_leaf
from ct_semantic_index import verified_journal
from monotone_graph import Reader
import ownerless_cochange
from packed_digit_runs import require
from rfc_catalog_query import verify_inclusion
import shared_issuance_cover as issued


def state_wire(state):
    return [state.epoch, state.size, state.raw, state.chain, state.births.wire(), state.groups.wire()]


def parse_state(trust, values):
    require(type(values) is list and len(values) == 6
            and all(type(a) is int and 0 <= a < 1 << 64 for a in values[:2])
            and all(type(a) is bytes and len(a) == 32 for a in values[2:4]), "malformed continued source state")
    epoch, size, raw, chain, birth, groups = values
    return ownerless_cochange.State(trust.policy, trust.rules().scope, epoch, size, chain, raw,
                                   Ref.read(birth), Ref.read(groups))


def receive(trust, native, old_image, new_image, host, notes, requests, packet, *, stored=None):
    require(type(packet) is list and len(packet) == 8 and packet[0] == b"CLcold02" and requests,
            "wrong sealed continuation response")
    _, receipt, original, signature, encoded, path, catalogue, proofs = packet
    if stored is None:
        require(type(receipt) is bytes and receipt, "missing continuation receipt")
        with TemporaryDirectory() as tmp:
            file = Path(tmp) / "continued.receipt"
            file.write_bytes(receipt)
            journal = verified_journal(host, new_image, file)
    else:
        require(receipt == b"" and type(stored) is tuple and len(stored) == 2
                and stored[0] == new_image and type(stored[1]) is bytes,
                "cached continuation was not licensed under the selected program")
        journal = stored[1]
    r = Reader(journal)
    require(r.take(8) == b"CLseal01" and r.take(32).hex() == old_image, "unapproved seed program")
    source, (start, _) = bind(trust, native, original, r.take(176), signature, notes)
    end, root = r.number(8), r.take(32)
    r.done()
    state = parse_state(trust, encoded)
    require(start < state.epoch <= end <= source[1].index and all(q[0] <= state.epoch for q in requests),
            "invalid historical cover for the original releases")
    verify_inclusion(end - start, state.epoch - start - 1, tail_leaf(state), root, tuple(path))
    ids = sorted({state.epoch} | {q[0] for q in requests})
    views, clocks = issued.verify_with_clocks(source, ids, catalogue)
    prior = views[state.epoch]
    require((state.size, state.raw, state.chain) == (prior.size, prior.raw, clocks[state.epoch]),
            "authorized raw/continuation fields differ from original issue")
    answers, _ = cochange_query_batch.read(state, views, requests, proofs)
    return answers, dict(receipt_bytes=len(receipt), held_bytes=len(journal) if stored is not None else 0,
                         origin_bytes=len(original), original_catalogue_bytes=len(catalogue), native_issues=len(ids),
                         tail_depth=end-start, opened_epoch=state.epoch, signed_size=source[2],
                         source_journal_sha256=sha256(original).hexdigest(), returned=sum(map(len, answers)))
