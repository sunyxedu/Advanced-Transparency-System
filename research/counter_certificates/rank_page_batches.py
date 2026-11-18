"""Immutable statements in independently certified batches and an original partial batch."""

from dataclasses import dataclass
from hashlib import sha256

from coarse_rank_catalog import number
from linear_belt import Domains, Manager, Store, Topology
from packed_digit_runs import require
from rank_page_cover import Cover, Directory


def digest(data):
    return sha256(data).digest()


def hash_value(value):
    return type(value) is bytes and len(value) == 32


@dataclass(frozen=True)
class Roots:
    full: bytes
    partial: bytes
    directory: bytes | None = None


@dataclass(frozen=True)
class Block:
    index: int
    root: bytes
    votes: tuple


@dataclass(frozen=True)
class DirectoryEvidence:
    batches: tuple
    authentication: bytes


@dataclass(frozen=True)
class Opening:
    position: int
    entry: object
    path: tuple


class Ed25519:
    name, key_bytes, sig_bytes = b'Ed25519', 32, 64

    def new_key(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        private = Ed25519PrivateKey.generate()
        return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), private

    def sign(self, private, message):
        return private.sign(message)

    def verify(self, public, message, signature):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        except (ValueError, InvalidSignature):
            return False
        return True


class MLDSA44:
    name, key_bytes, sig_bytes = b'ML-DSA-44', 1312, 2420

    def __init__(self):
        from pqcrypto.sign import ml_dsa_44
        self.impl = ml_dsa_44

    def new_key(self):
        return self.impl.generate_keypair()

    def sign(self, private, message):
        return self.impl.sign(private, message)

    def verify(self, public, message, signature):
        return self.impl.verify(public, message, signature)


class Policy:
    """Four role identities pinned across batch and checkpoint votes."""

    def __init__(self, context, size, scheme, keys, directory_limit=None):
        require(hash_value(context) and type(size) is int and size >= 2 and size & (size-1) == 0,
                'batch geometry')
        require(len(keys) == 4 and all(type(k) is bytes and len(k) == scheme.key_bytes for k in keys)
                and len(set(keys)) == 4, 'batch roster')
        self.size, self.scheme, self.keys = size, scheme, tuple(keys)
        self.context = digest(b'ats/rank-pages/roster/v1\0'+context+number(size)+
                              number(len(scheme.name))+scheme.name+b''.join(keys))
        self.directory_limit = directory_limit
        self.certificate_bytes = 1+3*scheme.sig_bytes
        self.directory_domain = None
        self.uses_auxiliary = True
        if directory_limit is not None:
            require(type(directory_limit) is int and 0 < directory_limit < 1 << 64, 'directory horizon')
            self.context = digest(b'ats/rank-pages/directory/v1\0'+self.context+number(directory_limit))
            self.directory_domain = Domains(self.context.hex(), 'completed-batch-directory')
            height = (max(1, directory_limit//size)-1).bit_length()
            self.uses_auxiliary = self.certificate_bytes < 32*height
        self.local = Domains(self.context.hex(), 'rank-page-block')
        self.global_domain = Domains(self.context.hex(), 'rank-page-sequence')

    def anchor(self, count, roots):
        require(type(roots) is Roots and hash_value(roots.full) and hash_value(roots.partial),
                'rank page roots')
        require(count % self.size != 0 or roots.partial == self.local.empty, 'aligned partial root')
        payload = self.context+b'A'+number(count)+roots.full+roots.partial
        if self.directory_domain is None:
            require(roots.directory is None, 'unexpected directory root')
        else:
            require(count <= self.directory_limit and hash_value(roots.directory), 'original directory root')
            require(count >= self.size or roots.directory == self.directory_domain.empty, 'empty directory')
            payload += roots.directory
        return digest(payload)

    def block_message(self, index, root):
        require(hash_value(root), 'certified block root')
        return self.context+b'B'+number(index)+root

    def checkpoint_message(self, identity):
        require(hash_value(identity), 'checkpoint identity')
        return self.context+b'C'+identity

    def authenticate(self, message, votes):
        require(type(votes) is tuple and 3 <= len(votes) <= 4, 'insufficient quorum')
        last = -1
        for pair in votes:
            require(type(pair) is tuple and len(pair) == 2, 'quorum member')
            member, signature = pair
            require(type(member) is int and last < member < 4 and type(signature) is bytes and
                    len(signature) == self.scheme.sig_bytes, 'noncanonical quorum member')
            require(self.scheme.verify(self.keys[member], message, signature), 'incorrect vote')
            last = member


class Batches:
    def __init__(self, policy, limit, retain, on_closed=None):
        self.policy, self.limit, self.retain, self.on_closed = policy, limit, retain, on_closed
        self.store = Store(policy.global_domain, limit) if retain else None
        self.global_tree = (self.store.manager if retain else Manager(policy.global_domain, False, limit))
        self.directory = None
        if policy.directory_domain is not None:
            require(limit <= policy.directory_limit, 'object limit exceeds directory horizon')
            self.directory = Directory(policy.directory_domain, retain)
        self.blocks = [] if retain else None
        self.start_block()

    def start_block(self):
        p = self.policy
        self.local_store = Store(p.local, p.size) if self.retain else None
        self.local_tree = self.local_store.manager if self.retain else Manager(p.local, False, p.size)

    def append(self, blob):
        require(type(blob) is bytes and self.count < self.limit, 'rank object bounds')
        at = self.count
        if self.retain:
            self.store.append(blob)
            self.local_store.append(blob)
        else:
            self.global_tree.append_leaf(self.policy.global_domain.leaf(blob))
            self.local_tree.append_leaf(self.policy.local.leaf(blob))
        if self.local_tree.count == self.policy.size:
            if self.retain:
                self.blocks.append(self.local_store)
            if self.directory is not None:
                self.directory.append(self.local_tree.root)
            if self.on_closed is not None and self.policy.uses_auxiliary:
                self.on_closed(at//self.policy.size, self.local_tree.root)
            self.start_block()
        return at

    @property
    def count(self):
        return self.global_tree.count

    def roots(self):
        directory = self.directory.root() if self.directory is not None else None
        return Roots(self.global_tree.root, self.local_tree.root, directory)

    def local_at(self, index):
        require(self.retain and 0 <= index <= len(self.blocks), 'retained batch')
        return self.local_store if index == len(self.blocks) else self.blocks[index]

    def archived_roots(self, count):
        require(self.retain and 0 <= count <= self.count, 'original object cut')
        index, length = divmod(count, self.policy.size)
        partial = self.local_at(index).root(length) if length else self.policy.local.empty
        directory = self.directory.at(index).root if self.directory is not None else None
        return Roots(self.store.root(count), partial, directory)

    def authorization(self, count, needed, certificate):
        targets = tuple(sorted(needed))
        if self.directory is None:
            return tuple(certificate(i) for i in targets)
        plan = Cover(count//self.policy.size, targets, 32, self.policy.certificate_bytes)
        batches = tuple((i, self.blocks[i].manager.root) for i in targets)
        auth = bytearray(b''.join(plan.siblings(self.directory.at(plan.n))))
        for i in plan.signed:
            cert = certificate(i)
            require(type(cert) is Block and cert.index == i and cert.root == self.blocks[i].manager.root,
                    'batch certificate unavailable')
            votes = cert.votes[:3]
            require(len(votes) == 3 and all(0 <= member < 4 for member, _ in votes), 'batch signer mask')
            auth.append(sum(1 << member for member, _ in votes))
            for _, signature in votes:
                auth.extend(signature)
        require(len(auth) == plan.cost, 'batch authentication width')
        return DirectoryEvidence(batches, bytes(auth))

    def open(self, count, at, entry):
        require(self.retain and 0 <= at < count <= self.count, 'original object position')
        index, offset = divmod(at, self.policy.size)
        length = min(self.policy.size, count-index*self.policy.size)
        return Opening(at, entry, tuple(self.local_at(index).inclusion(offset, length)))


def verify_local(domain, blob, at, size, root, path):
    require(type(path) is tuple, 'local path type')
    topology, directions = Topology(size), []
    node = topology.root
    while node.count > 1:
        left, right = topology.children(node)
        take_right = at >= right.start
        directions.append(take_right)
        node = right if take_right else left
    require(len(path) == len(directions) and all(hash_value(s) for s in path), 'local path shape')
    value = domain.leaf(blob)
    for right, sibling in zip(reversed(directions), path):
        value = domain.join(sibling, value) if right else domain.join(value, sibling)
    require(value == root, 'incorrect local path')


class Original:
    def __init__(self, policy, count, anchor, roots, certificates, max_blocks):
        require(type(count) is int and count > 0 and policy.anchor(count, roots) == anchor, 'original anchor')
        self.p, self.count, self.partial = policy, count, roots.partial
        self.roots, self.used = {}, set()
        if policy.directory_domain is not None:
            self.read_directory(roots.directory, certificates, max_blocks)
            return
        require(type(certificates) is tuple and len(certificates) <= max_blocks, 'too many batches')
        last = -1
        for cert in certificates:
            require(type(cert) is Block and type(cert.index) is int and last < cert.index < count//policy.size,
                    'ineligible batch')
            policy.authenticate(policy.block_message(cert.index, cert.root), cert.votes)
            self.roots[cert.index], last = cert.root, cert.index

    def read_directory(self, pinned, evidence, max_blocks):
        require(type(evidence) is DirectoryEvidence and type(evidence.batches) is tuple and
                len(evidence.batches) <= max_blocks and type(evidence.authentication) is bytes,
                'original directory evidence')
        for pair in evidence.batches:
            require(type(pair) is tuple and len(pair) == 2 and hash_value(pair[1]), 'batch root entry')
        targets = tuple(index for index, _ in evidence.batches)
        p = self.p
        plan = Cover(self.count//p.size, targets, 32, p.certificate_bytes)
        data = evidence.authentication
        require(len(data) == plan.cost, 'original authentication length')
        self.roots.update(evidence.batches)
        pos = len(data)-p.certificate_bytes*len(plan.signed)
        hashes = tuple(data[i:i+32] for i in range(0, pos, 32))
        plan.verify(p.directory_domain, pinned, self.roots, hashes)
        for index in plan.signed:
            mask = data[pos]
            pos += 1
            require(mask < 16 and mask.bit_count() == 3, 'three distinct batch voters')
            votes = []
            for member in range(4):
                if mask & (1 << member):
                    votes.append((member, data[pos:pos+p.scheme.sig_bytes]))
                    pos += p.scheme.sig_bytes
            p.authenticate(p.block_message(index, self.roots[index]), tuple(votes))

    def open(self, proof, blob):
        require(type(proof) is Opening and type(proof.position) is int and 0 <= proof.position < self.count,
                'object outside original cut')
        index, offset = divmod(proof.position, self.p.size)
        length = min(self.p.size, self.count-index*self.p.size)
        root = self.partial
        if length == self.p.size:
            require(index in self.roots, 'missing batch quorum')
            self.used.add(index)
            root = self.roots[index]
        verify_local(self.p.local, blob, offset, length, root, proof.path)

    def finish(self):
        require(self.used == self.roots.keys(), 'unused batch evidence')
