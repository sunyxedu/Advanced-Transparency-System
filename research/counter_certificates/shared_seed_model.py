"""Executable shared-seed layout and independent own-key replay.

Packed fields are real encodings; Python big-int rank/select, dictionary
deduplication and arithmetic do not establish the succinct RAM time bounds.
Fixture coefficients are reproducible test inputs, not a randomness theorem.
"""
from collections import Counter

import shared_seed_wire as s
import temporal_manifest_wire as w
from temporal_manifest_model import Inverse, Representatives, select_one


class BuildFailure(ValueError):
    def __init__(self, phase, counters):
        super().__init__('shared-seed build failed: '+phase)
        self.phase, self.counters = phase, dict(counters)


def tree(leaves, combine):
    assert leaves and len(leaves) & (len(leaves)-1) == 0
    result = [leaves]
    while len(result[-1]) > 1:
        row = result[-1]
        result.append([combine(row[i], row[i+1]) for i in range(0, len(row), 2)])
    return result


def opening(levels, position):
    result = []
    for row in levels[:-1]:
        result.append(row[position ^ 1])
        position //= 2
    return result


class Bits:
    def __init__(self, profile, role, length, value):
        assert length > 0 and 0 <= value < 1 << length
        self.profile, self.role, self.length, self.value = profile, role, length, value
        self.ones = value.bit_count()
        self.payloads, self.prefixes, leaves, prefix = [], [], [], 0
        blocks = (length+s.BLOCK-1)//s.BLOCK
        for index in range(blocks):
            block = (value >> (index*s.BLOCK)) & ((1 << s.BLOCK)-1)
            payload = block.to_bytes(32, 'little').hex()
            self.payloads.append(payload)
            self.prefixes.append(prefix)
            leaves.append(w.digest('fks-bit-block', profile, role, length, self.ones, index, prefix, payload))
            prefix += block.bit_count()
        for index in range(blocks, 1 << s.ceil_log(blocks)):
            leaves.append(w.digest('fks-bit-pad', profile, role, length, self.ones, index))
        self.tree = tree(leaves, lambda l, r: w.digest('fks-bit-node', profile, role, l, r))
        self.root = w.digest('fks-bit-root', profile, role, length, self.ones, self.tree[-1][0])

    @property
    def meta(self):
        return [self.length, self.ones, self.root]

    def rank(self, position):
        assert 0 <= position <= self.length
        return (self.value & ((1 << position)-1)).bit_count()

    def select(self, ordinal):
        return select_one(self.value, ordinal)

    def open(self, position):
        assert 0 <= position < self.length
        index = position//s.BLOCK
        return [position, self.prefixes[index], self.payloads[index], opening(self.tree, index)]

    def marker(self, ordinal):
        return self.open(self.select(ordinal))

    def fields(self):
        blocks = len(self.payloads)
        return dict(logical_bits=self.length, block_payload_bits=s.BLOCK*blocks,
                    block_prefix_bits=blocks*s.ceil_log(self.length+1),
                    merkle_hashes=sum(map(len, self.tree))+1)


class Pool:
    def __init__(self, profile, bits, values):
        self.profile, self.bits, self.values = profile, bits, list(values)
        self.encoded = [s.encoded_coefficient(value, bits) for value in values]
        count = len(values)
        if not count:
            self.tree, self.root = [], s.empty_pool(profile, bits)
            return
        leaves = [w.digest('fks-pool-item', profile, bits, count, i, value)
                  for i, value in enumerate(self.encoded)]
        for i in range(count, 1 << s.ceil_log(count)):
            leaves.append(w.digest('fks-pool-pad', profile, bits, count, i))
        self.tree = tree(leaves, lambda l, r: w.digest('fks-pool-node', profile, l, r))
        self.root = w.digest('fks-pool-root', profile, bits, count, self.tree[-1][0])

    def open(self, index):
        return self.encoded[index], opening(self.tree, index)


def capacity(count):
    if count < 2:
        return count
    return 1 << s.ceil_log(2*count*(count-1))


def fixture(profile, nonce, phase, attempt, index, bits):
    value = int(w.digest('FIXTURE-ONLY-fks-coefficient', profile, nonce, phase, attempt, index), 16)
    assert bits <= 256
    return (value & ((1 << bits)-1)) | 1


def build_assignment(profile, keys, sampler, max_primary, max_pools):
    distinct = len(keys)
    buckets, bits, limit = s.settings(profile, distinct)
    counters = Counter()

    def draw(phase, attempt, index):
        counters['coefficient_requests'] += 1
        try:
            value = sampler(phase, attempt, index, bits)
        except Exception as error:
            raise BuildFailure('sampler_exception', counters) from error
        counters['coefficient_draws'] += 1
        if not (type(value) is int and 0 < value < 1 << bits and value & 1):
            raise BuildFailure('coefficient', counters)
        return value

    for trial in range(max_primary):
        primary = draw('primary', trial, 0)
        groups = [[] for _ in range(buckets)]
        for ordinal, key in enumerate(keys):
            groups[s.multiply_shift(key, primary, bits, s.ceil_log(buckets))].append(ordinal)
        counters['primary_trials'] += 1
        counters['primary_key_evaluations'] += distinct
        if sum(len(group)**2 for group in groups) <= 6*distinct:
            break
        counters['rejected_primary_profiles'] += 1
    else:
        raise BuildFailure('primary_limit', counters)
    capacities = [capacity(len(group)) for group in groups]
    assert sum(capacities) <= 24*distinct
    for trial in range(max_pools):
        counters['pool_trials'] += 1
        selectors, pool, places = [0]*buckets, [], [None]*distinct
        unresolved = [i for i, group in enumerate(groups) if len(group) > 1]
        for group in groups:
            if len(group) == 1:
                places[group[0]] = 0
        for index in range(limit):
            if not unresolved:
                break
            multiplier = draw('secondary', trial, index)
            pool.append(multiplier)
            remaining = []
            for bucket in unresolved:
                seen = [False]*capacities[bucket]
                counters['cleared_secondary_slots'] += capacities[bucket]
                local, collision = [], False
                for ordinal in groups[bucket]:
                    position = s.multiply_shift(keys[ordinal], multiplier, bits, s.ceil_log(capacities[bucket]))
                    counters['secondary_key_evaluations'] += 1
                    if seen[position]:
                        collision = True
                        break
                    seen[position] = True
                    local.append(position)
                if collision:
                    remaining.append(bucket)
                else:
                    selectors[bucket] = index
                    for ordinal, position in zip(groups[bucket], local):
                        places[ordinal] = position
            unresolved = remaining
        if unresolved:
            counters['rejected_pool_limits'] += 1
            continue
        if sum(index+1 for index in selectors) > 8*buckets:
            counters['rejected_unary_caps'] += 1
            continue
        offsets, total = [], 0
        for size in capacities:
            offsets.append(total)
            total += size
        occupied = 0
        for bucket, group in enumerate(groups):
            for ordinal in group:
                occupied |= 1 << (offsets[bucket]+places[ordinal])
        assert occupied.bit_count() == distinct
        return primary, pool, capacities, selectors, occupied, counters
    raise BuildFailure('pool_limit', counters)


def encode_layout(profile, distinct, primary, pool, capacities, selectors, occupied):
    buckets, bits, limit = s.settings(profile, distinct)
    assert len(capacities) == len(selectors) == buckets and len(pool) <= limit
    total, boundaries = 0, 1
    for i, size in enumerate(capacities):
        total += size
        boundaries |= 1 << (total+i+1)
    unary, after = 0, 0
    for index in selectors:
        after += index+1
        unary |= 1 << (after-1)
    cells = (Bits(profile, 'capacity', total+buckets+1, boundaries),
             Bits(profile, 'selector', after, unary), Bits(profile, 'occupied', total, occupied))
    coefficients = Pool(profile, bits, pool)
    descriptor = [s.TAG, distinct, s.encoded_coefficient(primary, bits), len(pool), coefficients.root,
                  *[cell.meta for cell in cells]]
    s.checked_descriptor(profile, descriptor)
    return descriptor, cells, coefficients


class Table:
    def __init__(self, profile, source_keys, sampler=None, nonce=0, max_primary=64, max_pools=64):
        width, _, _ = w.parameters(profile)
        rows = list(source_keys)
        w.require(rows and all(w.natural(key, (1 << width)-1) for key in rows))
        w.require(type(max_primary) is int and max_primary > 0 and type(max_pools) is int and max_pools > 0)
        first = {}
        for position, key in enumerate(rows):
            first.setdefault(key, position)
        keys = list(first)
        sampler = sampler or (lambda phase, attempt, index, bits:
                              fixture(profile, nonce, phase, attempt, index, bits))
        primary, pool, capacities, selectors, occupied, counters = build_assignment(
            profile, keys, sampler, max_primary, max_pools)
        self.profile, self.mass, self.distinct = profile, len(rows), len(keys)
        self.descriptor, cells, self.pool = encode_layout(profile, len(keys), primary, pool, capacities, selectors, occupied)
        self.capacities, self.selectors, self.occupied = cells
        self.counters = dict(counters)
        self.representatives = Representatives(len(rows), list(first.values()))
        permutation = [self.occupied.rank(self.evaluate(key)[0]) for key in keys]
        self.inverse = Inverse(permutation)
        # Full keys, bucket lists, offsets, selected positions and permutation
        # are constructor scratch, not retained fields or callbacks.

    def context(self, key):
        buckets, bits, _ = s.settings(self.profile, self.distinct)
        primary = s.coefficient(self.descriptor[2], bits)
        bucket = s.multiply_shift(key, primary, bits, s.ceil_log(buckets))
        begin = self.capacities.select(bucket)-bucket
        end = self.capacities.select(bucket+1)-bucket-1
        size, multiplier = end-begin, None
        if size > 1:
            before = self.selectors.select(bucket-1) if bucket else -1
            index = self.selectors.select(bucket)-before-1
            multiplier = self.pool.values[index]
        return bucket, begin, size, multiplier

    def evaluate(self, key):
        _, begin, size, multiplier = self.context(key)
        if size == 0:
            return None, False
        _, bits, _ = s.settings(self.profile, self.distinct)
        position = begin+(s.multiply_shift(key, multiplier, bits, s.ceil_log(size)) if size > 1 else 0)
        return position, bool((self.occupied.value >> position) & 1)

    def proof(self, key):
        bucket, _, size, _ = self.context(key)
        selected, occupied = None, None
        if size > 1:
            current = self.selectors.marker(bucket)
            previous = self.selectors.marker(bucket-1) if bucket else None
            index = current[0]-(previous[0] if previous else -1)-1
            value, path = self.pool.open(index)
            selected = [current, previous, value, path]
        if size:
            occupied = self.occupied.open(self.evaluate(key)[0])
        return w.encode([1, [self.capacities.marker(bucket), self.capacities.marker(bucket+1)], selected, occupied])

    def recipe(self):
        unary = self.selectors.value.to_bytes((self.selectors.length+7)//8, 'little').hex()
        return [1, self.descriptor[2], self.pool.encoded[:], [self.selectors.length, unary]]

    def owner(self, vertex, key_at):
        assert vertex is not None and (self.occupied.value >> vertex) & 1

        def forward(ordinal):
            position = self.representatives.select(ordinal)
            slot, present = self.evaluate(key_at(position))
            assert present
            return self.occupied.rank(slot)

        ordinal, calls = self.inverse.invert(self.occupied.rank(vertex), forward)
        assert ordinal is not None and calls <= self.inverse.stride
        position = self.representatives.select(ordinal)
        assert self.evaluate(key_at(position)) == (vertex, True)
        return position, calls

    def fields(self):
        _, bits, limit = s.settings(self.profile, self.distinct)
        representatives = self.representatives.count*self.representatives.width+self.representatives.high_length
        inverse = self.inverse.count+self.inverse.marks.bit_count()*self.inverse.width
        return dict(bit_arrays={cell.role:cell.fields() for cell in (self.capacities,self.selectors,self.occupied)},
                    primary_bits=bits, pool_coefficient_bits=len(self.pool.values)*bits,
                    pool_merkle_hashes=sum(map(len,self.pool.tree))+1,
                    pool_count=len(self.pool.values), pool_limit=limit,
                    representatives=representatives, inverse=inverse)


def replay(profile, own_keys, recipe):
    """Independently check a recipe using only owned keys and public values."""
    width, _, _ = w.parameters(profile)
    owned = list(own_keys)
    w.require(owned and all(w.natural(key, (1 << width)-1) for key in owned))
    unique = set(owned)
    distinct = len(unique)
    buckets, bits, limit = s.settings(profile, distinct)
    w.shape(recipe, 4)
    version, primary_hex, encoded_pool, unary = recipe
    w.require(type(version) is int and version == 1 and type(encoded_pool) is list and len(encoded_pool) <= limit)
    primary = s.coefficient(primary_hex, bits)
    pool = [s.coefficient(value, bits) for value in encoded_pool]
    w.shape(unary, 2)
    length, encoded = unary
    w.require(w.natural(length, 8*buckets) and length >= buckets and
              type(encoded) is str and len(encoded) == 2*((length+7)//8))
    raw = bytes.fromhex(encoded)
    w.require(raw.hex() == encoded)
    stream = int.from_bytes(raw, 'little')
    w.require(stream < 1 << length and stream.bit_count() == buckets and stream >> (length-1) == 1)
    selectors, run = [], 0
    for position in range(length):
        if (stream >> position) & 1:
            selectors.append(run)
            run = 0
        else:
            run += 1
    groups = {}
    for key in unique:
        bucket = ((primary*key) % (1 << bits)) // (1 << (bits-s.ceil_log(buckets)))
        groups.setdefault(bucket, []).append(key)
    w.require(sum(len(group)*len(group) for group in groups.values()) <= 6*distinct)
    capacities, occupied, base, used = [], 0, 0, set()
    for bucket in range(buckets):
        group = groups.get(bucket, [])
        count = len(group)
        # Independent loop-based power-of-two rounding, not capacity().
        size = count
        if count > 1:
            size = 1
            while size < 2*count*(count-1):
                size *= 2
        capacities.append(size)
        index = selectors[bucket]
        if count <= 1:
            w.require(index == 0)
            positions = [0] if count else []
        else:
            w.require(index < len(pool))
            used.add(index)
            positions = [((pool[index]*key) % (1 << bits)) // ((1 << bits)//size) for key in group]
            w.require(len(set(positions)) == count)
        for position in positions:
            occupied |= 1 << (base+position)
        base += size
    w.require(len(pool) == (max(used)+1 if used else 0))
    descriptor, _, _ = encode_layout(profile, distinct, primary, pool, capacities, selectors, occupied)
    return descriptor
