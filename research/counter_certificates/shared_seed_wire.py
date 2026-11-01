"""Detached evaluation proofs for an audited shared-seed perfect function.

This module authenticates function evaluations under an externally pinned
descriptor. It does not authenticate a semantic set or a source owner. No
producer, auditor, key directory or private inverse is imported.
"""
import temporal_manifest_wire as w


BLOCK = 256
TAG = 'shared-seed-fks-v1'


def ceil_log(value):
    w.require(type(value) is int and value > 0)
    return (value-1).bit_length()


def settings(profile, distinct):
    width, _, _ = w.parameters(profile)
    w.require(w.natural(distinct, min(w.MAX_COUNT, 1 << width)) and distinct > 0)
    buckets = 1 << ceil_log(distinct)
    bits = max(width, ceil_log(24*distinct))
    return buckets, bits, 4+ceil_log(buckets)


def coefficient(value, bits):
    w.require(type(value) is str and len(value) == 2*((bits+7)//8))
    raw = bytes.fromhex(value)
    w.require(raw.hex() == value)
    number = int.from_bytes(raw, 'big')
    w.require(number < 1 << bits and number & 1 == 1)
    return number


def encoded_coefficient(value, bits):
    w.require(type(value) is int and 0 < value < 1 << bits and value & 1 == 1)
    return value.to_bytes((bits+7)//8, 'big').hex()


def multiply_shift(value, multiplier, bits, output_bits):
    w.require(w.natural(value, (1 << bits)-1) and w.natural(output_bits, bits))
    return ((multiplier*value) & ((1 << bits)-1)) >> (bits-output_bits)


def empty_pool(profile, bits):
    return w.digest('fks-pool-empty', profile, bits)


def checked_meta(meta, minimum, maximum, ones):
    w.shape(meta, 3)
    length, count, root = meta
    w.require(w.natural(length, maximum) and length >= minimum and
              w.natural(count, maximum) and count == ones and count <= length and w.is_hash(root))
    return length


def checked_descriptor(profile, descriptor):
    w.shape(descriptor, 8)
    tag, distinct, primary, pool_count, pool_root, capacities, selectors, occupied = descriptor
    w.require(tag == TAG)
    buckets, bits, limit = settings(profile, distinct)
    first = coefficient(primary, bits)
    w.require(w.natural(pool_count, limit) and w.is_hash(pool_root))
    if pool_count == 0:
        w.require(pool_root == empty_pool(profile, bits))
    slots = checked_meta(occupied, distinct, 24*distinct, distinct)
    checked_meta(capacities, slots+buckets+1, slots+buckets+1, buckets+1)
    checked_meta(selectors, buckets, 8*buckets, buckets)
    return buckets, bits, first


def checked_bit(profile, role, meta, proof):
    """Return a bound position, bit and number of preceding one bits."""
    w.shape(proof, 4)
    position, prefix, payload, path = proof
    length, ones, root = meta
    w.require(w.natural(position, length-1) and w.natural(prefix, ones) and w.is_hash(payload))
    index, offset = divmod(position, BLOCK)
    blocks = (length+BLOCK-1)//BLOCK
    w.require(type(path) is list and len(path) == ceil_log(blocks) and prefix <= index*BLOCK)
    value = int.from_bytes(bytes.fromhex(payload), 'little')
    if index == blocks-1 and length % BLOCK:
        w.require(value >> (length % BLOCK) == 0)
    w.require(prefix+value.bit_count() <= ones)
    node = w.digest('fks-bit-block', profile, role, length, ones, index, prefix, payload)
    at = index
    for sibling in path:
        w.require(w.is_hash(sibling))
        node = (w.digest('fks-bit-node', profile, role, sibling, node) if at & 1 else
                w.digest('fks-bit-node', profile, role, node, sibling))
        at //= 2
    w.require(at == 0 and w.digest('fks-bit-root', profile, role, length, ones, node) == root)
    return position, (value >> offset) & 1, prefix+(value & ((1 << offset)-1)).bit_count()


def checked_marker(profile, role, meta, ordinal, proof):
    position, bit, rank = checked_bit(profile, role, meta, proof)
    w.require(bit == 1 and rank == ordinal)
    return position


def checked_pool(profile, descriptor, index, encoded, path):
    _, bits, _ = settings(profile, descriptor[1])
    count, root = descriptor[3:5]
    w.require(w.natural(index) and index < count and type(path) is list and len(path) == ceil_log(count))
    value = coefficient(encoded, bits)
    node = w.digest('fks-pool-item', profile, bits, count, index, encoded)
    at = index
    for sibling in path:
        w.require(w.is_hash(sibling))
        node = (w.digest('fks-pool-node', profile, sibling, node) if at & 1 else
                w.digest('fks-pool-node', profile, node, sibling))
        at //= 2
    w.require(at == 0 and w.digest('fks-pool-root', profile, bits, count, node) == root)
    return value


def checked_evaluation(profile, descriptor, key, proof):
    buckets, bits, primary = checked_descriptor(profile, descriptor)
    width, _, _ = w.parameters(profile)
    w.require(w.natural(key, (1 << width)-1))
    w.shape(proof, 4)
    version, boundary, selected, occupied = proof
    w.require(type(version) is int and version == 1)
    w.shape(boundary, 2)
    bucket = multiply_shift(key, primary, bits, ceil_log(buckets))
    begin = checked_marker(profile, 'capacity', descriptor[5], bucket, boundary[0])-bucket
    end = checked_marker(profile, 'capacity', descriptor[5], bucket+1, boundary[1])-bucket-1
    w.require(0 <= begin <= end <= descriptor[7][0])
    capacity = end-begin
    w.require(capacity == 0 or capacity & (capacity-1) == 0)
    if capacity == 0:
        w.require(selected is None and occupied is None)
        return None, False, (bucket, begin, capacity, None)
    secondary, local = None, 0
    if capacity == 1:
        w.require(selected is None)
    else:
        w.shape(selected, 4)
        current, previous, encoded, pool_path = selected
        after = checked_marker(profile, 'selector', descriptor[6], bucket, current)
        if bucket == 0:
            w.require(previous is None)
            before = -1
        else:
            before = checked_marker(profile, 'selector', descriptor[6], bucket-1, previous)
        index = after-before-1
        secondary = checked_pool(profile, descriptor, index, encoded, pool_path)
        local = multiply_shift(key, secondary, bits, ceil_log(capacity))
    position, bit, _ = checked_bit(profile, 'occupied', descriptor[7], occupied)
    w.require(position == begin+local)
    return position, bool(bit), (bucket, begin, capacity, secondary)


def verify_evaluation(profile, descriptor, key, data):
    try:
        position, occupied, _ = checked_evaluation(profile, descriptor, key, w.decode(data))
        return True, (position, occupied)
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False, None


def verify_same_occupied_slot(profile, descriptor, query, other, data):
    """Only a function relation: callers must authenticate the other source key."""
    try:
        position, occupied, context = checked_evaluation(profile, descriptor, query, w.decode(data))
        width, _, _ = w.parameters(profile)
        w.require(occupied and w.natural(other, (1 << width)-1) and other != query)
        buckets, bits, primary = checked_descriptor(profile, descriptor)
        bucket, begin, capacity, secondary = context
        w.require(multiply_shift(other, primary, bits, ceil_log(buckets)) == bucket)
        local = 0 if capacity == 1 else multiply_shift(other, secondary, bits, ceil_log(capacity))
        return begin+local == position
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False
