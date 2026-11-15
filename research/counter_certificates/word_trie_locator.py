"""Exact current-key lookup by word chunks and one ordered mismatch search.

Established packed-trie/dictionary techniques, specialized to insertion-only
fixed-width keys. Python emulates bounded arithmetic; no timing or concrete
cryptographic randomness claim is made. Private hash collisions are exact.
"""

from dataclasses import dataclass
import random

from check_incremental_prefix_locator import Item, PrefixLocator, PrefixTable


class WordTable(PrefixTable):
    """Affine field hashing of an exact (length, word) key; cached on resize."""

    def __init__(self, word_bits, rng, collide=False):
        super().__init__(word_bits, b'', word_bits, collide)
        # Known Mersenne primes; each occupies at most three profile words.
        exponent = next(e for e in (17, 31, 61, 127)
                        if (1 << e)-1 > (word_bits+1)*(1 << word_bits))
        self.modulus = (1 << exponent)-1
        self.a, self.b = rng.randrange(1, self.modulus), rng.randrange(self.modulus)
        assert self.modulus.bit_length() <= 3*word_bits
        self.maximum_operand_bits = 0

    def hash_key(self, key):
        length, prefix = key
        assert type(length) is int and 0 <= length <= self.word_bits
        assert type(prefix) is int and 0 <= prefix < self.limit
        value = length*self.limit+prefix
        assert value < self.modulus
        product = self.a*value+self.b
        self.maximum_operand_bits = max(self.maximum_operand_bits, product.bit_length())
        assert self.maximum_operand_bits <= 6*self.word_bits+1
        self.hash_calls += 1
        self.hash_bytes += 2*((self.word_bits+7)//8)
        return 0 if self.collide else (product % self.modulus) & (self.limit-1)


class OrderedWords(PrefixLocator):
    def __init__(self, word_bits, rng, collide):
        super().__init__(word_bits, b'', word_bits, collide)
        self.table = WordTable(word_bits, rng, collide)


class Children:
    """Inline empty/unary maps, then exact and ordered word dictionaries."""

    def __init__(self, owner):
        self.owner = owner
        self.word = self.child = None
        self.exact = self.ordered = None
        self.count = 0

    def get(self, word):
        self.owner.exact_probes += 1
        if self.count < 2:
            return self.child if self.count and word == self.word else None
        return self.exact.get((self.owner.word_bits, word))

    def gap(self, word):
        self.owner.ordered_searches += 1
        if self.count < 2:
            pred = self.child if self.count and self.word < word else None
            succ = self.child if self.count and self.word > word else None
            return pred, succ, None
        place = self.ordered.locate(word)
        assert place.found is None
        return (None if place.pred is None else place.pred.value,
                None if place.succ is None else place.succ.value, place)

    def add(self, word, child, place=None):
        owner = self.owner
        if not self.count:
            self.word, self.child, self.count = word, child, 1
            owner.unary_initializations += 1
            return
        owner.old_map_insertions += 1
        if self.count == 1:
            assert word != self.word
            exact = WordTable(owner.word_bits, owner.rng, owner.collide)
            ordered = OrderedWords(owner.word_bits, owner.rng, owner.collide)
            for key, value in ((self.word, self.child), (word, child)):
                exact.get_or_add((owner.word_bits, key), value)
                ordered.insert(key, value, ordered.locate(key))
            self.exact, self.ordered = exact, ordered
            self.word = self.child = None
            owner.promotions += 1
        else:
            assert place is not None and place.found is None and place.key == word
            self.exact.reserve(1)
            # The ordered directory preflights its own finite table before mutation.
            self.ordered.insert(word, child, place)
            self.exact.get_or_add((owner.word_bits, word), child)
        self.count += 1

    def entries(self):
        """Diagnostic enumeration, excluded from ordinary lookup/insert."""
        if self.count < 2:
            return [] if not self.count else [(self.word, self.child)]
        return [(entry.key[1], entry.value) for entry in self.exact.entries()]


@dataclass(eq=False)
class Node:
    children: Children
    first: object = None
    last: object = None
    item: object = None


@dataclass(frozen=True)
class Located:
    owner: object
    epoch: int
    key: int
    words: tuple
    path: tuple
    missing: int
    child_place: object
    found: object
    pred: object
    succ: object


class WordTrie:
    def __init__(self, key_bits=256, seed=0, word_bits=64, collide=False):
        if type(key_bits) is not int or not 1 <= key_bits < 1 << 64:
            raise ValueError('invalid canonical key width')
        if word_bits not in (8, 16, 32, 64):
            raise ValueError('unsupported finite word profile')
        self.key_bits, self.word_bits = key_bits, word_bits
        self.limit = 1 << word_bits
        self.chunks = (key_bits+word_bits-1)//word_bits
        if self.chunks+1 >= self.limit:
            raise ValueError('key path exceeds address profile')
        self.rng, self.collide = random.Random(seed), collide
        self.root = Node(Children(self))
        self.nodes, self.count, self.epoch = 1, 0, 0
        self.encoded_words = self.exact_probes = self.ordered_searches = 0
        self.old_map_insertions = self.unary_initializations = self.promotions = 0
        self.endpoint_reads = self.endpoint_writes = 0

    def words(self, key):
        if type(key) is not int or key < 0 or key.bit_length() > self.key_bits:
            raise ValueError('invalid canonical key')
        width = self.word_bits//8
        encoded = key.to_bytes(self.chunks*width, 'big')
        self.encoded_words += self.chunks
        return tuple(int.from_bytes(encoded[i:i+width], 'big')
                     for i in range(0, len(encoded), width))

    def locate(self, key):
        words, node, path = self.words(key), self.root, [self.root]
        for depth, word in enumerate(words):
            child = node.children.get(word)
            if child is None:
                lower, upper, place = node.children.gap(word)
                pred = lower.last if lower is not None else (
                    None if node.first is None else node.first.prev)
                succ = upper.first if upper is not None else (
                    None if node.last is None else node.last.next)
                return Located(self, self.epoch, key, words, tuple(path), depth,
                               place, None, pred, succ)
            node = child
            path.append(node)
        assert node.item is not None
        return Located(self, self.epoch, key, words, tuple(path), self.chunks,
                       None, node.item, node.item.prev, node.item.next)

    def insert(self, key, value, location):
        if (not isinstance(location, Located) or location.owner is not self or
                location.epoch != self.epoch or location.key != key or
                location.found is not None):
            raise ValueError('stale or incompatible insertion handle')
        added = self.chunks-location.missing
        if self.count+1 >= self.limit or self.nodes+added >= self.limit:
            raise ValueError('finite word-trie capacity exhausted')
        item = Item(key, value, location.pred, location.succ)
        new_nodes = [Node(Children(self), item, item) for _ in range(added)]
        # Build the unlinked suffix first; all its maps are unary.
        for offset, node in enumerate(new_nodes[:-1]):
            node.children.add(location.words[location.missing+offset+1], new_nodes[offset+1])
        new_nodes[-1].item = item
        old = location.path[-1]
        old.children.add(location.words[location.missing], new_nodes[0], location.child_place)
        if item.prev is not None:
            item.prev.next = item
        if item.next is not None:
            item.next.prev = item
        for node in location.path:
            self.endpoint_reads += 2
            if node.first is location.succ:
                node.first = item
                self.endpoint_writes += 1
            if node.last is location.pred:
                node.last = item
                self.endpoint_writes += 1
        self.nodes += added
        self.count += 1
        self.epoch += 1
        assert self.nodes <= 1+self.count*self.chunks
        return item

    def check(self):
        """Exhaustive scalar audit, not part of the claimed operation bound."""
        leaves, stack, nodes, edges = [], [(self.root, 0, 0)], 0, 0
        while stack:
            node, depth, prefix = stack.pop()
            nodes += 1
            if depth == self.chunks:
                assert node.item is not None and node.item.key == prefix
                assert node.first is node.item and node.last is node.item
                assert node.children.count == 0
                leaves.append(node.item)
                continue
            entries = sorted(node.children.entries())
            assert len(entries) == node.children.count
            edges += len(entries)
            if entries:
                assert node.first is entries[0][1].first and node.last is entries[-1][1].last
            else:
                assert node is self.root and not self.count
            if node.children.ordered is not None:
                node.children.ordered.check()
                ordered_entries, bucket = [], node.children.ordered.first
                while bucket is not None:
                    local = [bucket.root]
                    while local:
                        current = local.pop()
                        if current is not None:
                            ordered_entries.append((current.item.key, current.item.value))
                            local.extend((current.left, current.right))
                    bucket = bucket.next
                assert sorted(ordered_entries) == entries
            for word, child in reversed(entries):
                stack.append((child, depth+1, (prefix << self.word_bits) | word))
        assert nodes == self.nodes and edges == nodes-1
        assert len(leaves) == self.count
        for i, item in enumerate(leaves):
            assert item.prev is (None if not i else leaves[i-1])
            assert item.next is (None if i+1 == len(leaves) else leaves[i+1])
        return leaves

    def accounting(self):
        totals = dict(keys=self.count, chunks=self.chunks, nodes=self.nodes,
                      encoded_words=self.encoded_words, exact_probes=self.exact_probes,
                      ordered_searches=self.ordered_searches,
                      old_map_insertions=self.old_map_insertions,
                      unary_initializations=self.unary_initializations,
                      promotions=self.promotions, endpoint_reads=self.endpoint_reads,
                      endpoint_writes=self.endpoint_writes, table_entries=0,
                      table_cells=0, chain_steps=0, hash_calls=0,
                      ordered_splits=0, maximum_hash_operand_bits=0)
        stack = [self.root]
        while stack:
            node = stack.pop()
            stack.extend(child for _, child in node.children.entries())
            if node.children.exact is None:
                continue
            for table in (node.children.exact, node.children.ordered.table):
                totals['table_entries'] += table.count
                totals['table_cells'] += len(table.heads)
                totals['chain_steps'] += table.chain_steps
                totals['hash_calls'] += table.hash_calls
                totals['maximum_hash_operand_bits'] = max(
                    totals['maximum_hash_operand_bits'], table.maximum_operand_bits)
            totals['ordered_splits'] += node.children.ordered.splits
        assert totals['table_entries'] <= 3*(self.nodes-1)
        assert totals['table_cells'] <= 8*(self.nodes-1)
        return totals
