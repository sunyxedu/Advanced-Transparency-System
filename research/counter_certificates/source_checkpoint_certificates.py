"""Concrete finite quorum certificates for the cached own-source diagnostic.

Public clients pin the roster externally. Honest role control, nonrollback
source state, and no leaked/reused one-time keys remain explicit premises.
This does not implement consensus, durable signing, or uniform PQ parameters.
"""

from copy import deepcopy
from hashlib import sha256

import approval_journal as journal
import cached_selective_source as cached
import dyadic_key_blocks as data
import finite_delegation_certificates as finite
import mac_selective_source as source


SCHEME = 'own-source-finite-certificates-v1'


def context(suite):
    return journal.encoded([SCHEME, suite.ctx]).decode()


def approval(roster, cp, attempt):
    if type(cp) is not roster.checkpoint_type or cp.context != roster.source:
        raise ValueError('source checkpoint')
    if type(attempt) is not int or not 1 <= attempt <= roster.maximum:
        raise ValueError('source publication attempt')
    return journal.encoded([SCHEME, roster.source, roster.identity, attempt, cp.identity().hex()])


class Roster:
    """Preprocessed public pins; no auditor object, archive or signing secret."""

    checkpoint_type = cached.Snapshot  # Application policy, never read from a packet.

    def __init__(self, suite, pins):
        self.source, self.quorum = suite.ctx, suite.config['quorum']
        self.auditors, self.faults = suite.config['auditors'], suite.config['faults']
        if not self.faults < self.quorum <= self.auditors or 2*self.quorum <= self.auditors+self.faults:
            raise ValueError('source quorum profile')
        if type(pins) is not list or len(pins) != self.auditors:
            raise ValueError('complete pinned roster required')
        self.pins, roots = {}, set()
        for original in pins:
            pin = deepcopy(original)
            if type(pin) is not dict or set(pin) != {'context', 'issuer', 'top'}:
                raise ValueError('source issuer pin')
            finite.checked_top(pin['top'])
            if type(pin['issuer']) is not str or pin['context'] != context(suite):
                raise ValueError('source issuer domain')
            if pin['top']['context'] != data.top_context(context(suite)) or pin['top']['issuer'] != pin['issuer']:
                raise ValueError('source delegation domain')
            if pin['issuer'] in self.pins or pin['top']['root'] in roots:
                raise ValueError('duplicate pinned role/key')
            self.pins[pin['issuer']] = pin
            roots.add(pin['top']['root'])
        self.maximum = min(finite.limit(p['top']['capacity']) for p in self.pins.values())
        self.identity = sha256(journal.encoded([SCHEME, self.source, self.auditors,
            self.faults, self.quorum, [self.pins[k] for k in sorted(self.pins)]])).hexdigest()

    def verify(self, cp, bundle):
        try:
            fields = {'scheme', 'source', 'roster', 'attempt', 'checkpoint', 'approvals'}
            if type(bundle) is not dict or set(bundle) != fields:
                return False
            if (bundle['scheme'], bundle['source'], bundle['roster']) != (SCHEME, self.source, self.identity):
                return False
            message = approval(self, cp, bundle['attempt'])
            if bundle['checkpoint'] != cp.identity().hex():
                return False
            packets = bundle['approvals']
            if type(packets) is not list or not self.quorum <= len(packets) <= self.auditors:
                return False
            seen = set()
            for packet in packets:
                if type(packet) is not dict or type(packet.get('issuer')) is not str:
                    return False
                role = packet['issuer']
                if role in seen or role not in self.pins:
                    return False
                if not finite.verify(self.pins[role], message, bundle['attempt'], packet):
                    return False
                seen.add(role)
            return True
        except (ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError, AssertionError):
            return False


class OwnSourceIssuer:
    roster_type = Roster

    def __init__(self, role, capacity=256):
        if type(role) is not source.Auditor or type(role.identity) is not bytes:
            raise ValueError('own-source role')
        self.role = role
        self.signer = finite.Issuer(context(role.suite), role.identity.hex(), capacity)
        self.pin = deepcopy(self.signer.pin)
        self.roster = None

    def bind(self, roster):
        if self.roster is not None or self.signer.e != 0:
            raise ValueError('roster already bound or signing begun')
        if type(roster) is not self.roster_type or roster.source != self.role.suite.ctx:
            raise ValueError('own-source roster')
        if roster.pins.get(self.pin['issuer']) != self.pin:
            raise ValueError('own-source key is not pinned')
        self.roster = roster

    def approve(self, attempt, cp):
        if self.roster is None or not self.role.accepts(cp):
            raise ValueError('checkpoint differs from completed own-source state')
        message = approval(self.roster, cp, attempt)
        self.signer.consume(attempt, message)

    def burn(self, attempt):
        if self.roster is None or type(attempt) is not int or not 1 <= attempt <= self.roster.maximum:
            raise ValueError('unbound or invalid source attempt')
        self.signer.consume(attempt, None)

    def packet(self, attempt):
        return self.signer.packet(attempt)


def bundle(roster, cp, attempt, packets):
    approval(roster, cp, attempt)
    return dict(scheme=SCHEME, source=roster.source, roster=roster.identity, attempt=attempt,
                checkpoint=cp.identity().hex(), approvals=deepcopy(packets))


class PublicCertification:
    """Unverified public transport; every require performs actual verification."""

    def __init__(self, roster, bundles):
        self.roster, self.bundles, self.checks = roster, {}, 0
        for packet in bundles:
            identity = packet['checkpoint']
            if identity in self.bundles:
                raise ValueError('duplicate checkpoint transport')
            self.bundles[identity] = deepcopy(packet)

    def require(self, cp):
        self.checks += 1
        packet = self.bundles.get(cp.identity().hex())
        if not self.roster.verify(cp, packet):
            raise AssertionError('unverified original checkpoint')
