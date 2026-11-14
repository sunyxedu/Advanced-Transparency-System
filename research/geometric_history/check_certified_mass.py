"""Complete real-witness cover diagnostics; linear certificate bytes/work count."""

from dataclasses import dataclass, replace
import json
from types import SimpleNamespace

from .certified_mass import PrefixArchive, State, verify_cover, verify_interval
from .check_snapshot_frontier import append_data
from .check_streamed_primitives import OnePass, rejected
from .replayed_witness_source import open_source
from .semantic_batches import Producer, verify_batch
from .shared_witness_archive import CompleteChronicle
from .snapshot_frontier import SnapshotFrontier


@dataclass(frozen=True)
class FullEvidence:
    records: tuple
    packet: object


class Harness:
    """Independent source builder; saved certificates are FULL ordinary witnesses."""

    def __init__(self, budget=64, context='mass-check'):
        self.producer = Producer(context=context, width=16, budget=budget)
        self.arena = self.producer.net.arena
        cp = self.producer.checkpoint
        self.data = SimpleNamespace(raw=CompleteChronicle(cp.context, 'raw'),
                                    rows=CompleteChronicle(cp.context, 'row'),
                                    parents=[None], boundaries=[cp])
        self.data.rows.append(self.producer.source.rows[0])
        self.archive = PrefixArchive(State(cp, 0))
        self.frontier = SnapshotFrontier(self.arena)
        self.checks = self.read_bytes = self.read_rows = 0
        self.last_rows = ()

    def check(self, old, new, evidence):
        if type(evidence) is not FullEvidence:
            return False
        packet = replace(evidence.packet, **{name: OnePass(getattr(evidence.packet, name))
                         for name in ('old_net', 'old_rows', 'rows', 'updates', 'controls')})
        rows, work = verify_interval(old, new, OnePass(evidence.records), packet)
        self.checks += 1
        self.read_bytes += work['raw_bytes']
        self.read_rows += len(rows)
        return True

    def advance(self, records):
        self.frontier.begin(self.producer.net.checkpoint)
        old, new, packet = self.producer.batch(records)
        rows, _ = verify_batch(old, new, records, packet)
        self.last_rows = rows
        append_data(self.data, new, records, rows)
        old_state = self.archive.states[-1]
        state = State(new, old_state.raw_bytes + sum(map(len, records)))
        weight = state.mass - old_state.mass
        plan = self.archive.plan(state)
        frame = self.frontier.plan(self.producer.net.checkpoint, weight)
        evidence = None
        if frame is not None:
            assert (frame.first, frame.last, frame.mass) == (plan.first, plan.last, plan.mass)
            source = open_source(self.data, frame.first, frame.last, self.arena, frame.start)
            try:
                stream = source.streams
                records = tuple(stream.records)
                packet = replace(stream.packet, **{name: tuple(getattr(stream.packet, name))
                                 for name in ('old_net', 'old_rows', 'rows', 'updates', 'controls')})
                evidence = FullEvidence(records, packet)
            finally:
                source.close()
        self.archive.publish(plan, evidence, self.check)
        self.frontier.finish(weight)
        self.arena.audit()
        return plan, evidence


def main():
    counts = dict(publications=0, historical_covers=0, certificate_checks=0,
                  full_witness_bytes_read=0, full_witness_rows_read=0,
                  rejected=0, saved_final_certificates=0)
    blocks = [(), (b'',), (b'a|first',), (b'a,b,a|two', b'|none'), (),
              (b'c|' + b'x' * 1025,), (b'a|last',), (), (b'd,e,f,g|fanout',)]
    blocks += [(str(i % 5).encode() + b',a|x',) for i in range(12)]
    for budget in (64, 512):
        h = Harness(budget)
        saved = [()]
        for records in blocks:
            plan, evidence = h.advance(records)
            saved.append(h.archive.cover(len(saved)))
            assert set(vars(h.archive)) == {'states', 'nodes', 'heads'}
            if evidence is not None:
                bad = replace(plan.new, raw_bytes=plan.new.raw_bytes + 1)
                counts['rejected'] += rejected(lambda: h.check(plan.old, bad, evidence))
            counts['rejected'] += rejected(lambda: h.archive.publish(plan, evidence, h.check))
            # Previously published covers must survive all subsequent merges.
            for at, old_cover in enumerate(saved):
                assert h.archive.cover(at) == old_cover
            counts['publications'] += 1
        genesis = h.archive.states[0]
        for at, state in enumerate(h.archive.states):
            cover = h.archive.cover(at)
            assert verify_cover(genesis, state, cover, h.check) == len(cover)
            counts['historical_covers'] += 1
            if cover:
                counts['rejected'] += rejected(lambda: verify_cover(genesis, state, cover[:-1], h.check))
                changed = (replace(cover[0], evidence=None),) + cover[1:]
                counts['rejected'] += rejected(lambda: verify_cover(genesis, state, changed, h.check))
                counts['rejected'] += rejected(lambda: verify_cover(
                    genesis, replace(state, raw_bytes=state.raw_bytes + 1), cover, h.check))
        last = h.archive.states[-1]
        counts['rejected'] += rejected(lambda: h.archive.plan(replace(last, raw_bytes=last.raw_bytes + 1)))
        counts['rejected'] += rejected(lambda: PrefixArchive(replace(genesis, raw_bytes=1)))
        counts['rejected'] += rejected(lambda: State(replace(last.checkpoint,
            net=replace(last.checkpoint.net, handle=7)), last.raw_bytes))
        # Actual verification must precede every mutation of publication state.
        first = next(node for node in h.archive.nodes if node.piece.old == genesis)
        fresh = PrefixArchive(genesis)
        plan = fresh.plan(first.piece.new)
        before = (tuple(fresh.states), tuple(fresh.nodes), tuple(fresh.heads))
        counts['rejected'] += rejected(lambda: fresh.publish(plan, first.piece.evidence,
                                                             lambda *args: False))
        assert before == (tuple(fresh.states), tuple(fresh.nodes), tuple(fresh.heads))
        fresh.publish(plan, first.piece.evidence, h.check)
        counts['saved_final_certificates'] += len(h.archive.nodes)
        counts['certificate_checks'] += h.checks
        counts['full_witness_bytes_read'] += h.read_bytes
        counts['full_witness_rows_read'] += h.read_rows
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
