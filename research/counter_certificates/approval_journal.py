"""Approval-journal and Lamport primitives for finite certificate diagnostics.

The gamma-chain verifier preserves the earlier public packet format.
No durable signing state, secure erasure, or PQ parameter claim is supplied.
"""
from hashlib import sha256
import json

BITS = 256


def encoded(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()


def digest(tag, *values):
    return sha256(b'H\0' + encoded([tag, *values])).digest()


def one_way(value):
    return sha256(b'F\0' + value).digest()


def gamma(e):
    return '0' * (e.bit_length() - 1) + format(e, 'b')


def branch_message(context, issuer, name, child_ids):
    return digest('branch-v1', context, issuer, name, child_ids)


def prefix_message(context, issuer, e, root):
    return digest('prefix-v1', context, issuer, e, root)


def leaf_hash(context, issuer, e, message):
    if message is None:
        return digest('journal-abort-v1', context, issuer, e)
    return digest('journal-approved-v1', context, issuer, e, message.hex())


def join(left, right):
    return digest('journal-node-v1', left.hex(), right.hex())


def key_id(context, issuer, name, public):
    return digest('key-id-v1', context, issuer, name, public).hex()


def sign_once(secret, message):
    number = int.from_bytes(message, 'big')
    return [pair[(number >> (BITS - 1 - i)) & 1].hex()
            for i, pair in enumerate(secret)]


def octets(value):
    if type(value) is not str or len(value) != 64:
        raise ValueError('digest encoding')
    result = bytes.fromhex(value)
    if len(result) != 32 or result.hex() != value:
        raise ValueError('noncanonical digest')
    return result


def verify_ots(public, message, signature):
    if type(public) is not list or len(public) != BITS:
        return False
    if type(signature) is not list or len(signature) != BITS:
        return False
    number = int.from_bytes(message, 'big')
    for i, pair in enumerate(public):
        if type(pair) is not list or len(pair) != 2:
            return False
        first, second = map(octets, pair)
        expected = (first, second)[(number >> (BITS - 1 - i)) & 1]
        if one_way(octets(signature[i])) != expected:
            return False
    return True


def verify(pin, expected_message, expected_attempt, packet):
    """Detached verifier; uses no producer, archive, signing secret, or current size."""
    try:
        fields = {'context', 'issuer', 'attempt', 'anchor', 'root', 'message',
                  'inclusion', 'keys', 'links', 'terminal'}
        if type(packet) is not dict or set(packet) != fields:
            return False
        if packet['context'] != pin['context'] or packet['issuer'] != pin['issuer']:
            return False
        e, a = packet['attempt'], packet['anchor']
        if type(e) is not int or type(a) is not int or not 1 <= e <= a < (1 << 64):
            return False
        if e != expected_attempt or e.bit_length() != a.bit_length():
            return False
        if packet['message'] != expected_message.hex():
            return False
        root = octets(packet['root'])
        code = gamma(a)
        keys, links = packet['keys'], packet['links']
        if type(keys) is not list or type(links) is not list:
            return False
        if len(keys) != len(code) + 1 or len(links) != len(code):
            return False
        context, issuer, wanted = pin['context'], pin['issuer'], pin['key_id']
        for i, public in enumerate(keys):
            name = code[:i]
            if key_id(context, issuer, name, public) != wanted:
                return False
            if i < len(code):
                link = links[i]
                if type(link) is not dict or set(link) != {'children', 'signature'}:
                    return False
                children = link['children']
                if type(children) is not list or len(children) != 2:
                    return False
                for child in children:
                    octets(child)
                if not verify_ots(public, branch_message(context, issuer, name, children), link['signature']):
                    return False
                wanted = children[int(code[i])]
            elif not verify_ots(public, prefix_message(context, issuer, a, root.hex()), packet['terminal']):
                return False

        # RFC-style iterative verification, independently structured from the prover.
        proof = packet['inclusion']
        if type(proof) is not list or len(proof) > a.bit_length():
            return False
        fn, sn = e - 1, a - 1
        current = leaf_hash(context, issuer, e, expected_message)
        for sibling in proof:
            if sn == 0:
                return False
            sibling = octets(sibling)
            if fn & 1 or fn == sn:
                current = join(sibling, current)
                while fn and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
            else:
                current = join(current, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and current == root
    except (ValueError, TypeError, KeyError, IndexError, OverflowError):
        return False


class Journal:
    def __init__(self, context, issuer):
        self.context, self.issuer = context, issuer
        self.messages = []
        self.levels = [[]]
        self.reads = self.hashes = 0

    def append(self, message):
        self.messages.append(message)
        e = len(self.messages)
        node = leaf_hash(self.context, self.issuer, e, message)
        self.levels[0].append(node)
        level = 0
        while len(self.levels[level]) % 2 == 0:
            node = join(self.levels[level][-2], self.levels[level][-1])
            level += 1
            if level == len(self.levels):
                self.levels.append([])
            self.levels[level].append(node)
        return e

    def subtree(self, start, count):
        if count <= 0 or start + count > len(self.messages):
            raise ValueError('subtree range')
        if count & (count - 1) == 0:
            if start % count:
                raise ValueError('subtree alignment')
            self.reads += 1
            return self.levels[count.bit_length() - 1][start // count]
        split = 1 << (count.bit_length() - 1)
        self.hashes += 1
        return join(self.subtree(start, split), self.subtree(start + split, count - split))

    def proof(self, index, count, start=0):
        if not 0 <= index < count or start + count > len(self.messages):
            raise ValueError('inclusion range')
        if count == 1:
            return []
        split = 1 << ((count - 1).bit_length() - 1)
        if index < split:
            return self.proof(index, split, start) + [self.subtree(start + split, count - split).hex()]
        return self.proof(index - split, count - split, start + split) + [self.subtree(start, split).hex()]

