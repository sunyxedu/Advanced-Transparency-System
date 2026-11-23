"""Share a learned directory opening and the original authenticated raw/posting multiproof across old windows."""

from bisect import bisect_right

from cochange_merkle_map import Session
from cochange_posting_index import key_head, lookup
import compact_history_read as history
from ct_balance_log import route
import external_prefix_caps as caps
import nested_terminal as terminal
from packed_digit_runs import require
import rank_batch_service as native
import rank_envelope_batch as joint
import rank_inferred_batch as ranked


def build(original, archive, state, views, requests):
    pins, qs = native.requests_at(requests, views, state)
    directory = Session(store=archive.nodes)
    nodes, claimed, items = {}, {}, {}
    hints = []
    for k in sorted(qs):
        key = route(k)
        clocks, versions = original.ordinary.versions.get(key, ((), ()))
        j = bisect_right(clocks, state.size) - 1
        item = versions[j].item if j >= 0 else None
        if hasattr(state, "births"):
            import ownerless_cochange
            hint = archive.locator.at(key, state.epoch)
            hints.append(hint)
            got = ownerless_cochange.lookup(directory, state, key, hint)
        else:
            got = lookup(directory, state, key)
        require(got == key_head(item), "original archive has a different selected head")
        _, nodes[k] = original.postings(k, state.epoch)
        claimed[k] = joint.batch_positions(nodes[k], qs[k])
        items[k] = item
    choices = []
    for derived in (False, True):
        meta = []
        for k in sorted(items):
            item = items[k]
            if item is not None:
                if derived:
                    meta.append(None if item.inputs == 1 else (item.inputs, item.height, item.root))
                else:
                    meta.append(history.item_wire(item))
        contents, _ = ranked.encode(original.tree.at(state.size), nodes, qs, claimed, pins, original.raw,
                                    derive_roots=derived, bulk=True)
        result = [b"CCunion2" if derived else b"CCunion1", directory.emitted, meta, contents]
        if hasattr(state, "births"):
            result = [b"CLquery1", hints, result]
        choices.append(caps.encode(result))
    return min(choices, key=len)


def read(state, views, requests, packet):
    pins, qs = native.requests_at(requests, views, state)
    incoming = caps.decode(packet)
    hints = {}
    if hasattr(state, "births"):
        require(type(incoming) is list and len(incoming) == 3 and incoming[0] == b"CLquery1"
                and type(incoming[1]) is list and len(incoming[1]) == len(qs), "invalid authenticated location hints")
        hints = dict(zip(sorted(qs), incoming[1], strict=True))
        incoming = incoming[2]
    tag, skeleton, fields, contents = incoming
    require(tag in (b"CCunion1", b"CCunion2") and type(fields) is list, "invalid native union proof")
    derived = tag == b"CCunion2"
    directory = Session(proof=skeleton)
    refs, bound, shape = {}, {}, {}
    pending = iter(fields)
    stop = object()
    for k in sorted(qs):
        if hasattr(state, "births"):
            import ownerless_cochange
            value = ownerless_cochange.lookup(directory, state, route(k), hints[k])
        else:
            value = lookup(directory, state, route(k))
        bound[k] = value
        if value is None:
            refs[k] = ()
            continue
        field = next(pending, stop)
        require(field is not stop, "missing positive posting root")
        if derived:
            require(field is None or type(field) is list and len(field) == 3 and type(field[0]) is int and field[0] > 1,
                    "invalid native root reconstruction")
            shape[k] = field
            refs[k] = (None,)
        else:
            term = history.item_from(field)
            require(term is not None and key_head(term) == value, "native positive key commitment mismatch")
            refs[k] = (term.ref,)
    directory.finish()
    require(next(pending, stop) is stop, "unused native root material")
    def connect(actual):
        for k, field in shape.items():
            v, = actual[k]
            item = terminal.one(v) if field is None else terminal.Item(field[0], field[1], v, field[2])
            require(key_head(item) == bound[k], "claimed interval lost original posting root")
    answers, stats = ranked.read(state.size, refs, qs, pins, contents, bind_roots=connect if derived else None)
    return tuple(answers[k, n, lo, hi, last] for _, n, _, k, lo, hi, last, _ in requests), stats
