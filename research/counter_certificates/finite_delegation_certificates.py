"""Finite Merkle delegation of dyadic approval keys; a correctness model.

Fixed SHA-256/Lamport primitives, independent 512-bit seeds, and an explicit
counter cap. This is standard composition, not an RFC signature suite or a
PQ parameter estimate. In-process fail-stop is not durable crash recovery.
All archive arrays remain in process; no small trusted-RAM claim is made.
"""

from hashlib import sha256
import json
import secrets

import approval_journal as journal
import dyadic_key_blocks as data


SCHEME = 'finite-merkle-delegation-v1'


def limit(capacity):
    if type(capacity) is not int or not 2 <= capacity <= 256 or capacity & (capacity-1):
        raise ValueError('delegation capacity must be a power of two in [2, 256]')
    return min((1 << capacity)-2, (1 << 64)-1)


def expand(context, issuer, capacity, i, seed):
    if type(seed) is not bytes or len(seed) != 64:
        raise ValueError('delegation seed')
    secret = [tuple(sha256(b'C\0'+journal.encoded(
        [SCHEME, context, issuer, capacity, i, seed.hex(), j, b])).digest()
        for b in (0, 1)) for j in range(journal.BITS)]
    return secret, [[journal.one_way(x).hex() for x in pair] for pair in secret]


def leaf(context, issuer, capacity, i, public):
    return journal.digest('finite-delegation-leaf-v1', context, issuer, capacity, i, public)


def join(context, issuer, capacity, h, i, left, right):
    return journal.digest('finite-delegation-node-v1', context, issuer, capacity,
                          h, i, left.hex(), right.hex())


def statement(context, issuer, capacity, ordinal, message):
    return journal.digest('finite-delegation-statement-v1', context, issuer,
                          capacity, ordinal, message.hex())


def checked_top(pin):
    if type(pin) is not dict or set(pin) != {'scheme', 'context', 'issuer', 'capacity', 'root'}:
        raise ValueError('delegation pin fields')
    if pin['scheme'] != SCHEME or type(pin['context']) is not str or type(pin['issuer']) is not str:
        raise ValueError('delegation pin domain')
    limit(pin['capacity'])
    journal.octets(pin['root'])


def delegation_packet(context, issuer, capacity, ordinal, record, levels):
    i = ordinal-1
    return dict(context=context, issuer=issuer, capacity=capacity,
                ordinal=ordinal, message=record['message'].hex(), public=record['public'],
                signature=record['signature'],
                path=[levels[h][(i >> h) ^ 1].hex() for h in range(capacity.bit_length()-1)])


class Delegations:
    def __init__(self, context, issuer, capacity):
        limit(capacity)
        if type(context) is not str or type(issuer) is not str:
            raise ValueError('delegation domain')
        self.context, self.issuer, self.capacity = context, issuer, capacity
        self.e, self.poisoned, self.records = 0, False, []
        self.seeds = [secrets.token_bytes(64) for _ in range(capacity)]
        leaves = [leaf(context, issuer, capacity, i,
                       expand(context, issuer, capacity, i, seed)[1])
                  for i, seed in enumerate(self.seeds)]
        self.levels = [leaves]
        for h in range(1, capacity.bit_length()):
            previous = self.levels[-1]
            self.levels.append([join(context, issuer, capacity, h, i//2,
                                     previous[i], previous[i+1])
                                for i in range(0, len(previous), 2)])
        self.pin = dict(scheme=SCHEME, context=context, issuer=issuer,
                        capacity=capacity, root=self.levels[-1][0].hex())

    def consume(self, ordinal, message):
        if self.poisoned:
            raise RuntimeError('delegation issuer stopped')
        if type(ordinal) is not int or ordinal != self.e+1 or ordinal > self.capacity:
            raise ValueError('nonsequential or exhausted delegation')
        if type(message) is not bytes:
            raise ValueError('delegation message')
        try:
            i = ordinal-1
            seed = self.seeds[i]
            self.seeds[i] = None
            secret, public = expand(self.context, self.issuer, self.capacity, i, seed)
            if leaf(self.context, self.issuer, self.capacity, i, public) != self.levels[0][i]:
                raise ValueError('delegation key changed')
            signature = journal.sign_once(secret, statement(
                self.context, self.issuer, self.capacity, ordinal, message))
            self.records.append(dict(message=message, public=public, signature=signature))
            self.e = ordinal
        except BaseException:
            self.poisoned = True
            raise

    def message(self, ordinal):
        if type(ordinal) is not int or not 1 <= ordinal <= self.e:
            raise ValueError('uncompleted delegation')
        return self.records[ordinal-1]['message']

    def packet(self, ordinal):
        self.message(ordinal)
        packet = delegation_packet(self.context, self.issuer, self.capacity, ordinal,
                                   self.records[ordinal-1], self.levels)
        return json.loads(json.dumps(packet))


def verify_delegation(pin, expected_message, expected_ordinal, packet):
    try:
        checked_top(pin)
        if type(expected_message) is not bytes or type(expected_ordinal) is not int:
            return False
        fields = {'context', 'issuer', 'capacity', 'ordinal', 'message', 'public', 'signature', 'path'}
        if type(packet) is not dict or set(packet) != fields:
            return False
        context, issuer, capacity = pin['context'], pin['issuer'], pin['capacity']
        if (packet['context'], packet['issuer'], packet['capacity']) != (context, issuer, capacity):
            return False
        ordinal = packet['ordinal']
        if type(packet['capacity']) is not int or type(ordinal) is not int:
            return False
        if ordinal != expected_ordinal or not 1 <= ordinal <= capacity:
            return False
        if packet['message'] != expected_message.hex():
            return False
        public = packet['public']
        if not journal.verify_ots(public, statement(context, issuer, capacity, ordinal,
                                                   expected_message), packet['signature']):
            return False
        i = ordinal-1
        current = leaf(context, issuer, capacity, i, public)
        path = packet['path']
        if type(path) is not list or len(path) != capacity.bit_length()-1:
            return False
        for h, sibling in enumerate(path, 1):
            sibling = journal.octets(sibling)
            left, right = (sibling, current) if i & 1 else (current, sibling)
            i >>= 1
            current = join(context, issuer, capacity, h, i, left, right)
        return i == 0 and current.hex() == pin['root']
    except (ValueError, TypeError, KeyError, IndexError, OverflowError):
        return False


class Issuer:
    def __init__(self, context, issuer, capacity=256):
        self.maximum = limit(capacity)
        if type(context) is not str or type(issuer) is not str:
            raise ValueError('data domain')
        self.context, self.issuer = context, issuer
        self.top = Delegations(data.top_context(context), issuer, capacity)
        self.journal = journal.Journal(context, issuer)
        self.e, self.poisoned, self.anchors = 0, False, {}
        first = data.Block(context, issuer, 0)
        first.append()
        self.blocks = {0: first, 1: data.Block(context, issuer, 1)}
        self.top.consume(1, data.block_message(context, issuer, 0, first.root()))
        self.preparing = 1
        self.pin = dict(context=context, issuer=issuer, top=dict(self.top.pin))

    def consume(self, e, message):
        if self.poisoned:
            raise RuntimeError('data issuer stopped')
        if type(e) is not int or e != self.e+1 or not 1 <= e <= self.maximum:
            raise ValueError('nonsequential or exhausted attempt')
        if message is not None and type(message) is not bytes:
            raise ValueError('approval message')
        try:
            r, i = e.bit_length()-1, e-(1 << (e.bit_length()-1))
            block = self.blocks[r]
            root = block.root()
            if self.top.message(r+1) != data.block_message(self.context, self.issuer, r, root):
                raise ValueError('data root changed')
            seed = block.seeds[i]
            block.seeds[i] = None
            secret, public = data.expand(self.context, self.issuer, r, i, seed)
            identifier = journal.key_id(self.context, self.issuer, data.key_name(r, i), public)
            if data.leaf(self.context, self.issuer, r, i, identifier) != block.levels[0][i]:
                raise ValueError('data key changed')
            if self.journal.append(message) != e:
                raise ValueError('journal schedule')
            anchor = None
            if message is not None:
                journal_root = self.journal.subtree(0, e).hex()
                signature = journal.sign_once(secret, data.data_message(
                    self.context, self.issuer, e, journal_root))
                anchor = dict(attempt=e, root=journal_root, public=public, signature=signature)
            future = self.blocks[self.preparing]
            if self.preparing != r+1:
                raise ValueError('preparation schedule')
            future.append()
            future.append()
            if len(future.seeds) == 1 << future.r:
                self.top.consume(future.r+1, data.block_message(
                    self.context, self.issuer, future.r, future.root()))
                self.preparing += 1
                self.blocks[self.preparing] = data.Block(self.context, self.issuer, self.preparing)
            # Only completed attempts become packet-generation anchors.
            if anchor is not None:
                self.anchors[r] = anchor
            self.e = e
        except BaseException:
            self.poisoned = True
            raise

    def packet(self, e):
        if getattr(self, 'detached', False):
            raise RuntimeError('use the detached public archive')
        if type(e) is not int or not 1 <= e <= self.e or self.journal.messages[e-1] is None:
            raise ValueError('not a completed approval')
        r = e.bit_length()-1
        anchor, block = self.anchors[r], self.blocks[r]
        a = anchor['attempt']
        packet = dict(context=self.context, issuer=self.issuer, attempt=e, anchor=a,
                      message=self.journal.messages[e-1].hex(), journal_root=anchor['root'],
                      journal_path=self.journal.proof(e-1, a), block_root=block.root(),
                      block_path=block.proof(a-(1 << r)), leaf_public=anchor['public'],
                      leaf_signature=anchor['signature'], delegation=self.top.packet(r+1))
        return json.loads(json.dumps(packet))

    def detach_public(self):
        """Stop signing, hand off public arrays, and drop private seed references."""
        if getattr(self, 'detached', False):
            raise ValueError('already detached')
        self.poisoned = self.top.poisoned = True
        archive = PublicArchive(self)
        for block in self.blocks.values():
            block.seeds = None
        self.top.seeds = None
        self.detached = True
        return archive

    def accounting(self):
        """Logical stored cells, including public arrays; not measured Python RAM."""
        data_slots = sum(len(block.seeds) for block in self.blocks.values())
        data_seeds = sum(seed is not None for block in self.blocks.values() for seed in block.seeds)
        top_seeds = sum(seed is not None for seed in self.top.seeds)
        ots = len(self.anchors)+len(self.top.records)
        return dict(completed_attempts=self.e, delegated_trees=self.top.e,
                    data_seed_slots=data_slots, delegation_seed_slots=len(self.top.seeds),
                    unused_data_seeds=data_seeds, unused_delegation_seeds=top_seeds,
                    private_seed_bytes=64*(data_seeds+top_seeds),
                    data_hash_cells=sum(len(level) for block in self.blocks.values() for level in block.levels),
                    delegation_hash_cells=sum(map(len, self.top.levels)),
                    journal_hash_cells=sum(map(len, self.journal.levels)),
                    retained_data_anchors=len(self.anchors), retained_ots_hash_cells=3*journal.BITS*ots,
                    approval_message_bytes=sum(len(m) for m in self.journal.messages if m is not None),
                    delegation_message_bytes=sum(len(r['message']) for r in self.top.records),
                    retained_blocks=len(self.blocks), journal_message_slots=len(self.journal.messages),
                    python_ram_measured=False, external_archive_authentication=False)


class PublicArchive:
    """Only public fields of a permanently stopped issuer; no seed/owner links.

The stopped issuer's arrays are retained by reference, not duplicated for
each old certificate. Mutating this archive cannot cause a new signature.
"""

    def __init__(self, stopped):
        if not stopped.poisoned or not stopped.top.poisoned:
            raise ValueError('stop signing before handing off arrays')
        self.context, self.issuer, self.e = stopped.context, stopped.issuer, stopped.e
        self.pin = json.loads(json.dumps(stopped.pin))
        self.journal = stopped.journal
        self.anchors = dict(stopped.anchors)
        self.blocks = {r: dict(root=stopped.blocks[r].root(), levels=stopped.blocks[r].levels)
                       for r in self.anchors}
        top = stopped.top
        self.delegations = dict(context=top.context, issuer=top.issuer, capacity=top.capacity,
                                records=top.records[:top.e], levels=top.levels)

    def packet(self, e):
        if type(e) is not int or not 1 <= e <= self.e or self.journal.messages[e-1] is None:
            raise ValueError('not a completed approval')
        r = e.bit_length()-1
        anchor, block, top = self.anchors[r], self.blocks[r], self.delegations
        a, i = anchor['attempt'], anchor['attempt']-(1 << r)
        packet = dict(context=self.context, issuer=self.issuer, attempt=e, anchor=a,
                      message=self.journal.messages[e-1].hex(), journal_root=anchor['root'],
                      journal_path=self.journal.proof(e-1, a), block_root=block['root'],
                      block_path=[block['levels'][h][(i >> h) ^ 1].hex() for h in range(r)],
                      leaf_public=anchor['public'], leaf_signature=anchor['signature'],
                      delegation=delegation_packet(top['context'], top['issuer'], top['capacity'],
                                                   r+1, top['records'][r], top['levels']))
        return json.loads(json.dumps(packet))


def verify(pin, expected_message, expected_attempt, packet):
    try:
        if type(pin) is not dict or set(pin) != {'context', 'issuer', 'top'}:
            return False
        checked_top(pin['top'])
        if type(expected_message) is not bytes or type(expected_attempt) is not int:
            return False
        maximum = limit(pin['top']['capacity'])
        if not 1 <= expected_attempt <= maximum or type(packet) is not dict:
            return False
        if type(packet.get('anchor')) is not int or not 1 <= packet['anchor'] <= maximum:
            return False
        return data.verify(pin, expected_message, expected_attempt, packet,
                           delegation_verifier=verify_delegation)
    except (ValueError, TypeError, KeyError, IndexError, OverflowError):
        return False
