"""Complete source history through retained wide-index anchors and two certificates.

All original source cuts remain queryable. Physical index versions outside
the accepted geometric anchors may be reclaimed. Cold historical queries
use the original counted Event-boundary and prefix-extension relation.
"""

from copy import deepcopy

import check_selective_raw as raw
import finite_delegation_certificates as finite
import paced_cached_index as paced_index
import retained_cached_index as index
import source_checkpoint_certificates as certificates
import wide_cached_source as direct


class Suite(direct.Suite):
    index_backend = index
    context_domain = b'ats/retained-wide-cached-source/v1\0'

    def __init__(self, original, profile, cut, *, paced_retirement=False):
        assert original.selective['freeze'] == 2
        if type(paced_retirement) is not bool:
            raise ValueError('private retention policy')
        if paced_retirement:
            self.index_backend = paced_index
        super().__init__(original, profile, cut)


Snapshot, Auditor = direct.Snapshot, direct.Auditor


class Producer(direct.Producer):
    def __init__(self, suite, mapper):
        self.anchors = {}
        super().__init__(suite, mapper)
        self.retention = self.index.retention

    def accept(self, cp, certification, fault=None):
        # Genuine approval and completed source checks precede all retirement.
        super().accept(cp, certification, fault)
        self.anchors[cp.rows.bit_length()-1] = cp
        self.retention.install(cp.index)

    def selected(self, cp):
        self.original(cp)
        chosen = self.anchors[cp.rows.bit_length()-1]
        assert cp.rows <= chosen.rows < 2*cp.rows
        assert self.retention.selected(cp.index) == chosen.index
        return chosen

    latest = raw.Producer.latest

    def retained_accounting(self):
        """Full arena enumeration for diagnostics, not update work."""
        arena, r = self.archive.objects, self.retention
        tables = arena.young, arena.frozen
        slots = sum(len(table) for table in tables)
        return dict(objects=slots, coordinates=len(arena.young_entries)+len(arena.frozen_entries),
            body_bytes=sum(len(obj.body) for table in tables for obj in table.values()),
            digest_bytes=slots*self.suite.p.digest_bytes,
            original_source_cuts=len(self.accepted), anchor_count=len(self.anchors),
            anchor_row_mass=sum(cp.rows for cp in self.anchors.values()),
            anchor_budget=r.anchor_budget, retired_roots=r.retired,
            created_objects=arena.work['allocated_objects'], arena_work=dict(arena.work),
            retention_work=dict(r.work), current_index_present=self.index is not None,
            historical_header_handles=0 if self.index is None else len(self.index.block_versions))


class Reader(direct.Reader):
    latest = raw.Reader.latest

    @raw.reject_errors
    def head(self, cp, key, proof):
        return self.old_head(cp, key, proof)[0]


class OwnSourceIssuer(certificates.OwnSourceIssuer):
    def __init__(self, role, identity, capacity=256):
        if type(role) is not Auditor or type(role.suite) is not Suite:
            raise ValueError('retained wide own-source role')
        if type(identity) is not bytes or not identity:
            raise ValueError('own-source identity')
        self.role = role
        self.signer = finite.Issuer(certificates.context(role.suite), identity.hex(), capacity)
        self.pin, self.roster = deepcopy(self.signer.pin), None
