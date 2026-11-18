"""Exercise resumable prefix enumeration and linking at genuine historical RFC checkpoints."""

from dataclasses import dataclass
import json
from random import Random

from check_rfc_catalog_argument import frame
from ct_cold_disclosure import TreeHash
from quasilinear_caps import CappedCalendar
from rank_page_cover import Directory
from rfc_belt_index import BeltIndex, GENESIS, verify_query, verify_step
from rfc_catalog_query import Query


@dataclass(frozen=True)
class Receipt:
    start: int
    end: int
    before: bytes
    after: bytes


def extend(left, right):
    if left.end != right.start or left.after != right.before:
        raise ValueError('nonadjacent public state commitments')
    return Receipt(left.start, right.end, left.before, right.after)


def exercise(horizon, depth, alpha, beta, protocol):
    schedule = CappedCalendar(horizon, depth, alpha, beta)
    rng = Random(157+horizon)
    directory = Directory(TreeHash, True)
    index = BeltIndex()
    roots = [GENESIS.digest()]
    records, keys, original = [], [], [TreeHash.empty]
    receipts, caps = {}, {}
    proof = visits = None
    caps_done = answers = largest = max_visits = cap_inputs = count = 0
    for tick in range(1, horizon+1):
        if protocol:
            labels = rng.choices(range(15), k=rng.randrange(5))
            raw = frame(labels, tick.to_bytes(4, 'big')) if tick % 23 else b'\xff'
            before = index.state
            step = index.append(raw)
            assert verify_step(before, raw, step) == index.state
            records.append(raw)
            keys.append(set(labels) if tick % 23 else set())
            roots.append(index.state.digest())
            directory.append_leaf(TreeHash.leaf(raw))
            original.append(directory.root())
        else:
            roots.append(TreeHash.leaf(tick.to_bytes(8, 'big')))
        for part in schedule.base.service(tick):
            interval = part.interval
            if part.offset+part.units != interval.scale.work:
                continue
            a, b, s = interval.start, interval.end, interval.scale
            if s.child_width:
                root = Receipt(a, a, roots[a], roots[a])
                for i in range(a, b, s.child_width):
                    root = extend(root, receipts[i, i+s.child_width])
            else:
                root = Receipt(a, b, roots[a], roots[b])
            assert root.before == roots[a] and root.after == roots[b]
            receipts[a, b] = root
        job = schedule.active(tick)
        if job and tick == job.release:
            visits = schedule.visits(job)
            joined = Receipt(0, 0, roots[0], roots[0])
            cap_inputs = count = 0
            proof = None
        if job and job.end not in caps:
            budget = schedule.quota
            while budget and visits is not None:
                budget -= 1
                try:
                    child = next(visits)
                except StopIteration:
                    visits = None
                    assert joined.end == job.end and cap_inputs <= schedule.input_limit
                    proof = schedule.prove_cost(cap_inputs)
                    continue
                count += 1
                assert count <= schedule.visit_limit
                if child is not None:
                    assert child.scale.ready(child.end) < job.release and child.scale.width >= schedule.block
                    joined = extend(joined, receipts[child.start, child.end])
                    cap_inputs += schedule.check_cost(child.scale.inputs)
            if proof is not None:
                proof = max(0, proof-budget)
                if not proof:
                    caps[job.end] = joined
                    caps_done += 1
                    max_visits = max(max_visits, count)
            if tick == job.due:
                assert job.end in caps
        head, pieces = schedule.packet(tick)
        state = caps[head.end] if head else Receipt(0, 0, roots[0], roots[0])
        if head:
            assert head.due <= tick
        for piece in pieces:
            assert piece.scale.width <= schedule.block and piece.scale.ready(piece.end) <= tick
            state = extend(state, receipts[piece.start, piece.end])
        assert state == Receipt(0, tick, roots[0], roots[-1])
        largest = max(largest, len(pieces)+(head is not None))
        if protocol and tick % 5 == 0:
            pin = rng.randrange(tick+1)
            lo, hi = sorted((rng.randrange(pin+1), rng.randrange(pin+1)))
            q = Query(rng.randrange(18), lo, hi, bool(tick % 2))
            assert state.after == index.state.digest()
            result = verify_query(index.state, pin, original[pin], q, index.read(pin, q))
            wanted = tuple((i, records[i]) for i in range(lo, hi) if q.key in keys[i])
            assert result == (wanted[-1:] if q.latest else wanted)
            answers += 1
    return caps_done, answers, largest, max_visits


def check():
    cuts = caps = queries = largest = visits = 0
    for n in (1, 2, 37, 319, 777, 2049):
        for depth in (2, 3, 4):
            for alpha, beta in ((1, 0), (1, 2), (2, 1)):
                c, q, s, v = exercise(n, depth, alpha, beta, n == 319)
                cuts += n
                caps += c
                queries += q
                largest, visits = max(largest, s), max(visits, v)
    return dict(stopped_prefixes=cuts, completed_caps=caps, historical_key_queries=queries,
                largest_receipt_count=largest, maximum_cap_traversal_visits=visits)


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
