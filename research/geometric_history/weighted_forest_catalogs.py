"""Weighted historical queries backed by independent raw-forest certificates.

The shared catalog/bridge query logic is unchanged. Only full cover
authentication reconstructs the global State from local certified forests.
Full-witness diagnostic backends still have linear proof verification costs.
"""

from dataclasses import dataclass

from .counted_history import require
from .forest_raw_catalog import Evidence, PrefixBuilder, Statement, prepare as prepare_interval
from .static_raw_catalog import State, check_step
from .weighted_static_catalogs import (Archive as StaticArchive, Catalog, Certified, Node,
                                       Plan, _verify_query, proposed)


@dataclass(frozen=True)
class Pending:
    plan: Plan
    records: tuple
    statement: Statement | None
    catalog: Catalog | None
    evidence: Evidence | None


class Archive(StaticArchive):
    def __init__(self, context='local-forest/comma-prefix-v1'):
        super().__init__(context)

    def plan(self, new):
        check_step(self.states[-1], new)
        first, current = len(self.states) - 1, self.heads[-1]
        mass = new.mass - self.states[-1].mass
        if mass:
            while current is not None:
                child = self.nodes[current]
                weight = child.certified.statement.mass
                if weight.bit_length() > mass.bit_length():
                    break
                first, mass, current = child.first, mass + weight, child.previous
        return Plan(new, first, len(self.states), current)

    def prepare(self, records):
        require(type(records) is tuple, 'incoming raw tuple')
        old = self.states[-1]
        new = proposed(old, records, self.raw.frontier(old.raw_count))
        plan = self.plan(new)
        if not records:
            return Pending(plan, records, None, None, None)
        first = self.states[plan.first].raw_count
        combined = tuple(bytes.fromhex(self.raw.values[i]) for i in range(first, old.raw_count)) + records
        statement, evidence, values, tree = prepare_interval(old.context, first, combined)
        return Pending(plan, records, statement, Catalog(values, tree), evidence)

    def commit(self, pending, certificate, check):
        require(type(pending) is Pending and pending.plan == self.plan(pending.plan.new),
                'stale local publication plan')
        plan, statement = pending.plan, pending.statement
        old = self.states[-1]
        require(proposed(old, pending.records, self.raw.frontier(old.raw_count)) == plan.new,
                'local publication source mismatch')
        if pending.records:
            first = self.states[plan.first]
            require(type(statement) is Statement and statement.context == old.context
                    and statement.first == first.raw_count and statement.stop == plan.new.raw_count
                    and statement.raw_bytes == plan.new.raw_bytes - first.raw_bytes
                    and statement.count == plan.new.incidences - first.incidences,
                    'local publication counters')
            require(type(pending.catalog) is Catalog and pending.catalog.tree.root == statement.root
                    and pending.catalog.tree.count == len(pending.catalog.values) == statement.count,
                    'local publication catalog')
            # Private publisher check; this old frontier is NOT a proof input.
            prefix = PrefixBuilder(old.context)
            prefix.count = first.raw_count
            sizes = [1 << i for i in reversed(range(first.raw_count.bit_length()))
                     if first.raw_count >> i & 1]
            prefix.stack = list(zip(sizes, self.raw.frontier(first.raw_count)))
            require(prefix.root() == first.raw_root, 'publisher archived prefix')
            prefix.append(statement.first, statement.stop, statement.source_roots)
            require(prefix.root() == plan.new.raw_root, 'publisher interval source binding')
            require(certificate is not None and check(statement, certificate) is True,
                    'local correspondence certificate rejected')
        else:
            require(statement is None and pending.catalog is None and pending.evidence is None
                    and certificate is None and plan.new == old, 'empty local publication')
        # Every check precedes mutation of accepted state, source or catalog pins.
        for raw in pending.records:
            self.raw.append(raw.hex())
        if pending.records:
            index = len(self.nodes)
            self.nodes.append(Node(Certified(statement, certificate), plan.first, plan.previous))
            self.catalogs[index], head = pending.catalog, index
        else:
            head = self.heads[-1]
        self.states.append(plan.new)
        self.heads.append(head)
        publication, band = len(self.states) - 1, plan.new.mass.bit_length() - 1
        previous_anchor = self.bands.get(band)
        for index in self.ids(publication):
            require(index in self.catalogs, 'missing local cover catalog')
            self.pins[index] += 1
        self.bands[band] = publication
        if previous_anchor is not None:
            for index in self.ids(previous_anchor):
                self.pins[index] -= 1
                if not self.pins[index]:
                    del self.pins[index], self.catalogs[index]
                    self.deleted_catalogs += 1


def verify_cover(target, cover, check):
    require(type(target) is State and type(cover) is tuple, 'local cover frame')
    prefix, byte_count, incidence_count, previous_rank = PrefixBuilder(target.context), 0, 0, None
    for item in cover:
        require(type(item) is Certified and type(item.statement) is Statement, 'local certificate frame')
        statement = item.statement
        require(statement.context == target.context and statement.first == prefix.count
                and statement.stop <= target.raw_count, 'local cover interval')
        rank = statement.mass.bit_length() - 1
        require(previous_rank is None or previous_rank > rank, 'local cover ranks')
        require(item.proof is not None and check(statement, item.proof) is True,
                'local cover certificate rejected')
        prefix.append(statement.first, statement.stop, statement.source_roots)
        byte_count += statement.raw_bytes
        incidence_count += statement.count
        previous_rank = rank
    require(target == State(target.context, prefix.count, prefix.root(), byte_count, incidence_count),
            'local cover target state')
    return len(cover)


def verify_query(context, pinned, key, start, stop, packet, check, latest=False):
    return _verify_query(context, pinned, key, start, stop, packet, check, latest, verify_cover)
