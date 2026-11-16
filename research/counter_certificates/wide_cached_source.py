"""Wide cached routing, bounded row copies and actual own-source certificates.

The backend is an application policy, never selected by proof contents.
Finite mixed hash widths remain a diagnostic, not uniform PQ parameters.
"""

from copy import deepcopy

import cached_selective_source as base
import finite_delegation_certificates as finite
import source_checkpoint_certificates as certificates
import wide_cached_index as index


class Suite(base.Suite):
    index_backend, profile_type = index, index.Profile
    context_domain = b'ats/wide-cached-selective-source/v1\0'


Snapshot, Producer, Auditor, Reader = base.Snapshot, base.Producer, base.Auditor, base.Reader


class OwnSourceIssuer(certificates.OwnSourceIssuer):
    def __init__(self, role, identity, capacity=256):
        if type(role) is not Auditor or type(role.suite) is not Suite:
            raise ValueError('wide own-source role')
        if type(identity) is not bytes or not identity:
            raise ValueError('own-source identity')
        self.role = role
        self.signer = finite.Issuer(certificates.context(role.suite), identity.hex(), capacity)
        self.pin, self.roster = deepcopy(self.signer.pin), None
