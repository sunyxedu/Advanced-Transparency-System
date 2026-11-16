"""Private current-value MACs with trusted canonical write ordinals.

Typed relation diagnostic using finite HMAC-SHA256. Receipt release is an
outer-transaction commit boundary: the caller must finish its own source
phase first. This is neither a public proof nor durable rollback protection.
"""

from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256
import hmac
from secrets import token_bytes


def natural(x):
    return type(x) is int and x >= 0


@dataclass(frozen=True)
class Receipt:
    profile: bytes
    slot: int
    ordinal: int
    digest: bytes
    tag: bytes


@dataclass(frozen=True)
class Opening:
    receipt: Receipt
    payload: bytes

    @property
    def slot(self):
        return self.receipt.slot


@dataclass(frozen=True)
class Prepared:
    owner: object = field(repr=False)
    rows: int
    slots: int
    slot: int
    old: object
    leaf: bytes


class InjectedFailure(RuntimeError):
    pass


class Auditor:
    def __init__(self, profile, identity, key=None):
        assert type(identity) is bytes and len(identity) == 32
        assert type(profile.value_context) is bytes and len(profile.value_context) == 32
        key = token_bytes(32) if key is None else key
        assert type(key) is bytes and len(key) == 32
        self.profile, self.identity, self.key = profile, identity, key
        self.context = sha256(b'ats/private-current-receipts/v1\0'+
                              profile.value_context+identity).digest()
        self.rows, self.slots, self.versions = 0, 0, []
        self.pending = self.last_plan = self.last_receipt = None
        self.work = Counter()

    def message(self, slot, ordinal, digest):
        p = self.profile
        assert natural(slot) and slot < p.limit
        assert natural(ordinal) and ordinal < p.limit and p.valid_hash(digest)
        return (b'ats/current-row-mac/v1\0'+self.context+p.uint(slot)+p.uint(ordinal)+
                len(digest).to_bytes(8, 'big')+digest)

    def _tag(self, slot, ordinal, digest):
        # Private routine: callers must not expose a general provider signing
        # oracle. Only release() issues tags on the own prepared leaf.
        body = self.message(slot, ordinal, digest)
        self.work['mac_calls'] += 1
        self.work['mac_input_bytes'] += len(body)
        return hmac.digest(self.key, body, 'sha256')

    def authenticate(self, receipt):
        try:
            assert self.pending is None
            assert type(receipt) is Receipt and receipt.profile == self.context
            assert natural(receipt.slot) and receipt.slot < self.slots
            assert natural(receipt.ordinal) and receipt.ordinal == self.versions[receipt.slot]
            assert type(receipt.tag) is bytes and len(receipt.tag) == 32
            expected = self._tag(receipt.slot, receipt.ordinal, receipt.digest)
            assert hmac.compare_digest(receipt.tag, expected)
            self.work['authenticated_digests'] += 1
            return receipt.digest
        except (AssertionError, AttributeError, IndexError, TypeError, ValueError, OverflowError):
            self.work['rejected_digests'] += 1
            return None

    def read(self, opening):
        try:
            assert type(opening) is Opening and type(opening.payload) is bytes
            value = self.authenticate(opening.receipt)
            assert value is not None
            r = opening.receipt
            assert value == self.profile.leaf(r.slot, r.ordinal, opening.payload, self.work)
            self.work['accepted_reads'] += 1
            return opening.payload
        except (AssertionError, AttributeError, TypeError, ValueError, OverflowError):
            self.work['rejected_reads'] += 1
            return None

    def prepare(self, slot, payload, evidence=None):
        p = self.profile
        assert self.pending is None and evidence is None
        assert natural(slot) and slot <= self.slots and slot < p.limit and self.rows < p.limit
        old = None if slot == self.slots else self.versions[slot]
        leaf = p.leaf(slot, self.rows, payload, self.work)
        return Prepared(self, self.rows, self.slots, slot, old, leaf)

    def commit(self, plan, fail_after_root=False):
        assert type(plan) is Prepared and plan.owner is self and self.pending is None
        assert type(fail_after_root) is bool
        assert (plan.rows, plan.slots) == (self.rows, self.slots)
        assert plan.old == (None if plan.slot == self.slots else self.versions[plan.slot])
        fresh = plan.slot == self.slots
        if fresh:
            self.versions.append(plan.rows)
        else:
            self.versions[plan.slot] = plan.rows
        if fail_after_root:
            if fresh:
                self.versions.pop()
            else:
                self.versions[plan.slot] = plan.old
            raise InjectedFailure('restored the private version before release')
        self.rows += 1
        self.slots += int(fresh)
        self.pending = plan
        self.work['committed_assignments'] += 1

    def restored(self, plan, error):
        assert type(error) is InjectedFailure and self.pending is None
        assert (self.rows, self.slots, len(self.versions)) == (plan.rows, plan.slots, plan.slots)
        assert plan.old == (None if plan.slot == self.slots else self.versions[plan.slot])

    def rollback(self, plan):
        assert type(plan) is Prepared and plan.owner is self and self.pending is plan
        assert (self.rows, self.slots, self.versions[plan.slot]) == (
            plan.rows+1, plan.slots+int(plan.slot == plan.slots), plan.rows)
        if plan.slot == plan.slots:
            self.versions.pop()
        else:
            self.versions[plan.slot] = plan.old
        self.rows, self.slots, self.pending = plan.rows, plan.slots, None
        self.work['committed_assignments'] -= 1
        self.work['rolled_back_assignments'] += 1

    def release(self, plan):
        """Call ONLY after the outer own-source transaction is committed."""
        assert type(plan) is Prepared and plan.owner is self
        if self.pending is None:
            assert plan is self.last_plan and self.rows == plan.rows+1
            return self.last_receipt
        assert self.pending is plan and self.versions[plan.slot] == plan.rows
        receipt = Receipt(self.context, plan.slot, plan.rows, plan.leaf,
                          self._tag(plan.slot, plan.rows, plan.leaf))
        self.last_plan, self.last_receipt, self.pending = plan, receipt, None
        self.work['released_receipts'] += 1
        return receipt

    def accounting(self):
        assert len(self.versions) == self.slots
        assert all(natural(v) and v < self.rows for v in self.versions)
        return dict(rows=self.rows, slots=self.slots, trusted_ordinal_words=len(self.versions),
            pending_plans=int(self.pending is not None), last_receipts=int(self.last_receipt is not None),
            retained_payloads=0, historical_versions=0, mac_key_bytes=32, mac_tag_bytes=32)


class Provider:
    """Untrusted, per-auditor current receipt store; contains no MAC key."""

    def __init__(self):
        self.receipts = []

    def accept(self, receipt):
        assert type(receipt) is Receipt and natural(receipt.slot) and natural(receipt.ordinal)
        assert receipt.slot <= len(self.receipts)
        if receipt.slot == len(self.receipts):
            self.receipts.append(receipt)
        else:
            self.receipts[receipt.slot] = receipt

    def opening(self, slot, payload):
        assert natural(slot) and slot < len(self.receipts)
        return Opening(self.receipts[slot], payload)
