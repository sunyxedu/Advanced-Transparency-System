"""Finite functional model, not XMSS, a durable signer, or a PQ instantiation."""
from hashlib import sha256
import secrets

import approval_journal as prior

BITS = prior.BITS


def top_context(context):
    return prior.encoded(['merkle-block-issuer-v1', context]).decode()


def block_message(context, issuer, r, root):
    return prior.encoded(['delegate-v1', context, issuer, r, root])


def data_message(context, issuer, e, root):
    return prior.digest('data-prefix-v2', context, issuer, e, root)


def key_name(r, i):
    return 'block/' + str(r) + '/' + str(i)


def expand(context, issuer, r, i, seed):
    assert type(seed) is bytes and len(seed) == 64
    secret = []
    public = []
    for j in range(BITS):
        pair = tuple(sha256(b'D\0' + prior.encoded(
            ['leaf-secret-v1', context, issuer, r, i, seed.hex(), j, b])).digest()
                     for b in (0, 1))
        secret.append(pair)
        public.append([prior.one_way(x).hex() for x in pair])
    return secret, public


def leaf(context, issuer, r, i, identifier):
    return prior.digest('block-leaf-v1', context, issuer, r, i, identifier)


def join(context, issuer, r, height, ordinal, left, right):
    return prior.digest('block-node-v1', context, issuer, r, height, ordinal,
                        left.hex(), right.hex())


class Block:
    def __init__(self, context, issuer, r):
        self.context, self.issuer, self.r = context, issuer, r
        self.seeds = []
        self.levels = [[]]

    def append(self):
        i = len(self.seeds)
        if i >= 1 << self.r:
            raise ValueError('full block')
        seed = secrets.token_bytes(64)
        _, public = expand(self.context, self.issuer, self.r, i, seed)
        identifier = prior.key_id(self.context, self.issuer, key_name(self.r, i), public)
        self.seeds.append(seed)
        self.levels[0].append(leaf(self.context, self.issuer, self.r, i, identifier))
        h = 0
        while len(self.levels[h]) % 2 == 0:
            if h + 1 == len(self.levels):
                self.levels.append([])
            parent = join(self.context, self.issuer, self.r, h + 1,
                          len(self.levels[h + 1]), self.levels[h][-2], self.levels[h][-1])
            self.levels[h + 1].append(parent)
            h += 1

    def root(self):
        if len(self.seeds) != 1 << self.r:
            raise ValueError('unfinished block')
        return self.levels[self.r][0].hex()

    def proof(self, i):
        self.root()
        if not 0 <= i < 1 << self.r:
            raise ValueError('leaf range')
        return [self.levels[h][(i >> h) ^ 1].hex() for h in range(self.r)]


def verify(pin, expected_message, expected_attempt, packet, *, delegation_verifier=prior.verify):
    """The caller selects the pinned delegation policy; the packet never does."""
    try:
        fields = {'context', 'issuer', 'attempt', 'anchor', 'message', 'journal_root',
                  'journal_path', 'block_root', 'block_path', 'leaf_public',
                  'leaf_signature', 'delegation'}
        if type(packet) is not dict or set(packet) != fields:
            return False
        context, issuer = pin['context'], pin['issuer']
        if packet['context'] != context or packet['issuer'] != issuer:
            return False
        if pin['top']['context'] != top_context(context) or pin['top']['issuer'] != issuer:
            return False
        e, a = packet['attempt'], packet['anchor']
        if type(e) is not int or type(a) is not int or not 1 <= e <= a < 1 << 64:
            return False
        if e != expected_attempt or e.bit_length() != a.bit_length():
            return False
        if packet['message'] != expected_message.hex():
            return False
        r, i = a.bit_length() - 1, a - (1 << (a.bit_length() - 1))
        root, journal_root = prior.octets(packet['block_root']), prior.octets(packet['journal_root'])
        if not delegation_verifier(pin['top'], block_message(context, issuer, r, root.hex()),
                            r + 1, packet['delegation']):
            return False
        public = packet['leaf_public']
        if not prior.verify_ots(public, data_message(context, issuer, a, journal_root.hex()),
                                packet['leaf_signature']):
            return False
        identifier = prior.key_id(context, issuer, key_name(r, i), public)
        current = leaf(context, issuer, r, i, identifier)
        proof = packet['block_path']
        if type(proof) is not list or len(proof) != r:
            return False
        for h, sibling in enumerate(proof, 1):
            sibling = prior.octets(sibling)
            left, right = (sibling, current) if i & 1 else (current, sibling)
            i >>= 1
            current = join(context, issuer, r, h, i, left, right)
        if i or current != root:
            return False
        proof = packet['journal_path']
        if type(proof) is not list or len(proof) > a.bit_length():
            return False
        fn, sn = e - 1, a - 1
        current = prior.leaf_hash(context, issuer, e, expected_message)
        for sibling in proof:
            if sn == 0:
                return False
            sibling = prior.octets(sibling)
            if fn & 1 or fn == sn:
                current = prior.join(sibling, current)
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
            else:
                current = prior.join(current, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and current == journal_root
    except (ValueError, TypeError, KeyError, IndexError, OverflowError):
        return False
