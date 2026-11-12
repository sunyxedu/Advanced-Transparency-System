"""Bounded-word PSF equation/norm verifier component, NOT a secure signature API.

Public setup and fixture encoding deliberately use scalar Python integers.
The verification data path uses counted, bounded Boolean/shift operations on
bit planes. SHA-256 is only a finite diagnostic hash; no growing PQ security,
constant-time execution, production parser or native performance is claimed.
"""

from dataclasses import dataclass
from hashlib import sha256


class Words:
    def __init__(self, width):
        if width < 8 or width & (width - 1):
            raise ValueError("word width must be a power of two, at least eight")
        self.width = width
        self.full = (1 << width) - 1
        self.alu = self.loads = 0

    def op(self, kind, a, b=0):
        if not 0 <= a <= self.full:
            raise ValueError("unbounded data operand")
        if kind in ('left', 'right'):
            if not 0 <= b <= self.width:
                raise ValueError("invalid shift")
            result = a << b if kind == 'left' else a >> b
        else:
            if not 0 <= b <= self.full:
                raise ValueError("unbounded data operand")
            if kind == 'and':
                result = a & b
            elif kind == 'or':
                result = a | b
            elif kind == 'xor':
                result = a ^ b
            else:
                raise ValueError("unknown operation")
        self.alu += 1
        return result & self.full

    def mask(self, bits):
        if not 0 <= bits <= self.width:
            raise ValueError("invalid mask size")
        return self.op('right', self.full, self.width - bits)

    def read(self, raw, offset, length):
        """At most two physical loads; no whole-input integer conversion."""
        if not 0 <= length <= self.width:
            raise ValueError("invalid load size")
        word, shift = divmod(offset, self.width)
        byte_width = self.width // 8

        def load(index):
            self.loads += 1
            return int.from_bytes(raw[index * byte_width:(index + 1) * byte_width], 'little')

        value = self.op('right', load(word), shift)
        if shift + length > self.width:
            value = self.op('or', value, self.op('left', load(word + 1), self.width - shift))
        return self.op('and', value, self.mask(length))


class Planes:
    def __init__(self, count, modulus, words):
        if count < 1 or count & (count - 1) or modulus < 3:
            raise ValueError("invalid vector parameters")
        self.n, self.q, self.words = count, modulus, words
        self.bits = (modulus - 1).bit_length()
        self.chunks = (count + words.width - 1) // words.width
        self.active = tuple(words.mask(min(words.width, count - i * words.width))
                            for i in range(self.chunks))
        self.zero = (0,) * self.chunks
        self._low_masks = {}

    def binary(self, kind, a, b):
        if len(a) != self.chunks or len(b) != self.chunks:
            raise ValueError("wrong plane shape")
        return tuple(self.words.op(kind, x, y) for x, y in zip(a, b))

    def inv(self, a):
        return self.binary('xor', a, self.active)

    def constant(self, value, width):
        """Expand PUBLIC setup constants, never received scalar coordinates."""
        return tuple(self.active if (value >> i) & 1 else self.zero for i in range(width))

    def decode(self, raw, stored_count, width, start=0, take=None):
        total = stored_count * width
        if len(raw) != (total + 7) // 8 or (total % 8 and raw[-1] >> (total % 8)):
            raise ValueError("noncanonical plane length or padding")
        take = min(self.n, stored_count - start) if take is None else take
        if start < 0 or not 0 <= take <= min(self.n, stored_count - start):
            raise ValueError("invalid plane window")
        planes = []
        for bit in range(width):
            row = []
            for chunk in range(self.chunks):
                index = chunk * self.words.width
                length = min(self.words.width, max(0, take - index))
                row.append(self.words.read(raw, bit * stored_count + start + index, length)
                           if length else 0)
            planes.append(tuple(row))
        return tuple(planes)

    def select(self, mask, yes, no):
        if len(yes) != len(no):
            raise ValueError("different coordinate widths")
        return tuple(self.binary('xor', y, self.binary('and', mask, self.binary('xor', x, y)))
                     for x, y in zip(yes, no))

    def add(self, a, b, width=None):
        width = max(len(a), len(b)) + 1 if width is None else width
        carry, output = self.zero, []
        for i in range(width):
            x = a[i] if i < len(a) else self.zero
            y = b[i] if i < len(b) else self.zero
            xy = self.binary('xor', x, y)
            output.append(self.binary('xor', xy, carry))
            carry = self.binary('or', self.binary('and', x, y), self.binary('and', xy, carry))
        return tuple(output)

    def subtract(self, a, b, width=None):
        width = max(len(a), len(b)) if width is None else width
        borrow, output = self.zero, []
        for i in range(width):
            x = a[i] if i < len(a) else self.zero
            y = b[i] if i < len(b) else self.zero
            xy = self.binary('xor', x, y)
            output.append(self.binary('xor', xy, borrow))
            borrow = self.binary('or', self.binary('and', self.inv(x), y),
                                 self.binary('and', self.inv(xy), borrow))
        return tuple(output), borrow

    def less(self, a, b):
        return self.subtract(a, b)[1]

    def mod_add(self, a, b):
        summed = self.add(a, b, self.bits + 1)
        difference, borrow = self.subtract(summed, self.constant(self.q, self.bits + 1))
        return self.select(borrow, summed, difference)[:self.bits]

    def mod_subtract(self, a, b):
        difference, borrow = self.subtract(a, b, self.bits)
        correction = tuple(self.binary('and', borrow, plane)
                           for plane in self.constant(self.q, self.bits))
        return self.add(difference, correction, self.bits)

    def mod_multiply(self, a, b):
        result, current = (self.zero,) * self.bits, a
        for bit in b:
            selected = tuple(self.binary('and', bit, plane) for plane in current)
            result = self.mod_add(result, selected)
            current = self.mod_add(current, current)
        return result

    def signed_modulo(self, a, power_modulus):
        result = (self.zero,) * self.bits
        for bit in reversed(a):
            result = self.mod_add(self.mod_add(result, result),
                                  (bit,) + (self.zero,) * (self.bits - 1))
        correction = tuple(self.binary('and', a[-1], plane)
                           for plane in self.constant(power_modulus, self.bits))
        return self.mod_subtract(result, correction)

    def magnitude(self, a):
        flipped = tuple(self.binary('xor', plane, a[-1]) for plane in a)
        return self.add(flipped, (a[-1],), len(a))

    def square(self, a):
        width = 2 * len(a)
        result = (self.zero,) * width
        for bit, mask in enumerate(a):
            term = ((self.zero,) * bit
                    + tuple(self.binary('and', mask, plane) for plane in a))
            result = self.add(result, term, width)
        return result

    def low_mask(self, stride):
        if stride in self._low_masks:
            return self._low_masks[stride]
        if stride >= self.words.width:
            result = tuple(mask if (i * self.words.width) & stride == 0 else 0
                           for i, mask in enumerate(self.active))
        else:
            value = self.words.mask(stride)
            period = 2 * stride
            while period < min(self.words.width, self.n):
                value = self.words.op('or', value, self.words.op('left', value, period))
                period *= 2
            result = tuple(self.words.op('and', value, mask) for mask in self.active)
        self._low_masks[stride] = result
        return result

    def permute(self, a, stride):
        if stride < 1 or stride >= self.n or stride & (stride - 1):
            raise ValueError("invalid XOR partner stride")
        if stride >= self.words.width:
            step = stride // self.words.width
            self.words.loads += len(a) * self.chunks
            return tuple(tuple(plane[i ^ step] for i in range(self.chunks)) for plane in a)
        masks = self.low_mask(stride)
        result = []
        for plane in a:
            row = []
            for value, mask in zip(plane, masks):
                low = self.words.op('left', self.words.op('and', value, mask), stride)
                high = self.words.op('and', self.words.op('right', value, stride), mask)
                row.append(self.words.op('or', low, high))
            result.append(tuple(row))
        return tuple(result)

    def norm(self, a):
        result = self.square(self.magnitude(a))
        stride = 1
        while stride < self.n:
            result = self.add(result, self.permute(result, stride))
            stride *= 2
        return result

    def first_lane_leq(self, a, bound):
        width = max(len(a), bound.bit_length())
        too_large = self.less(self.constant(bound, width), a)
        return not (too_large[0] & 1)

    def equal(self, a, b, count=None):
        count = self.n if count is None else count
        if len(a) != len(b):
            return False
        difference = self.zero
        for x, y in zip(a, b):
            difference = self.binary('or', difference, self.binary('xor', x, y))
        for i, value in enumerate(difference):
            size = min(self.words.width, max(0, count - i * self.words.width))
            if self.words.op('and', value, self.words.mask(size)):
                return False
        return True


def encode_planes(values, width):
    """Scalar SETUP/FIXTURE encoder; not called by verification."""
    if any(not 0 <= x < 1 << width for x in values):
        raise ValueError("coordinate does not fit")
    raw = bytearray((len(values) * width + 7) // 8)
    for bit in range(width):
        for i, value in enumerate(values):
            at = bit * len(values) + i
            raw[at // 8] |= ((value >> bit) & 1) << (at % 8)
    return bytes(raw)


@dataclass(frozen=True)
class Parameters:
    degree: int
    modulus: int
    signed_bits: int
    norm_bound: int
    root: int
    forward: tuple
    inverse: tuple
    inverse_length: int
    signed_power: int


def setup(degree, modulus, signed_bits, norm_bound):
    """Polynomial public setup in the admitted family; toy search in checks."""
    n = 2 * degree
    if degree < 2 or degree & (degree - 1) or (modulus - 1) % n:
        raise ValueError("invalid transform parameters")
    # The caller must establish primality; finding a root does not prove it.
    root = next((x for x in range(2, modulus)
                 if pow(x, n, modulus) == 1 and pow(x, n // 2, modulus) == modulus - 1), None)
    if root is None:
        raise ValueError("no required root")
    bits = (modulus - 1).bit_length()
    forward, inverse = [], []
    stride = degree
    while stride:
        exponents = [(i % stride) * n // (2 * stride) for i in range(n)]
        forward.append((stride, encode_planes([pow(root, x, modulus) for x in exponents], bits)))
        inverse.append((stride, encode_planes([pow(root, -x, modulus) for x in exponents], bits)))
        stride //= 2
    return Parameters(degree, modulus, signed_bits, norm_bound, root,
                      tuple(forward), tuple(reversed(inverse)), pow(n, -1, modulus),
                      pow(2, signed_bits, modulus))


def transform(engine, value, parameters, inverse=False):
    tables = parameters.inverse if inverse else parameters.forward
    for stride, encoded in tables:
        other = engine.permute(value, stride)
        low_mask = engine.low_mask(stride)
        low = engine.select(low_mask, value, other)
        high = engine.select(low_mask, other, value)
        twiddle = engine.decode(encoded, engine.n, engine.bits)
        if inverse:
            high = engine.mod_multiply(high, twiddle)
            first, second = engine.mod_add(low, high), engine.mod_subtract(low, high)
        else:
            first = engine.mod_add(low, high)
            second = engine.mod_multiply(engine.mod_subtract(low, high), twiddle)
        value = engine.select(low_mask, first, second)
    if inverse:
        value = engine.mod_multiply(value, engine.constant(parameters.inverse_length, engine.bits))
    return value


def product(engine, a, b, parameters):
    transformed = engine.mod_multiply(transform(engine, a, parameters), transform(engine, b, parameters))
    ordinary = transform(engine, transformed, parameters, True)
    return engine.mod_subtract(ordinary, engine.permute(ordinary, parameters.degree))


def first_accepted(engine, candidates, degree):
    invalid = engine.inv(engine.less(candidates, engine.constant(engine.q, engine.bits)))
    # Canonical original indices, not received hints or a scalar scan.
    indices = tuple(engine.inv(engine.low_mask(1 << bit))
                    for bit in range(engine.n.bit_length() - 1))
    key, payload = indices + (invalid,), candidates
    outer = 2
    while outer <= engine.n:
        stride = outer // 2
        while stride:
            other_key, other_payload = engine.permute(key, stride), engine.permute(payload, stride)
            lt, gt = engine.less(key, other_key), engine.less(other_key, key)
            want_min = engine.inv(engine.binary('xor', engine.low_mask(outer), engine.low_mask(stride)))
            swap = engine.binary('or', engine.binary('and', want_min, gt),
                                 engine.binary('and', engine.inv(want_min), lt))
            key = engine.select(swap, other_key, key)
            payload = engine.select(swap, other_payload, payload)
            stride //= 2
        outer *= 2
    word, bit = divmod(degree - 1, engine.words.width)
    accepted = not ((key[-1][word] >> bit) & 1)
    return payload if accepted else (engine.zero,) * engine.bits, accepted


def copy_prefix(source, planes, destination, count):
    if source.words is not destination.words or not 0 <= count <= min(source.n, destination.n):
        raise ValueError("incompatible vector copy")
    result = []
    for plane in planes:
        row = []
        for i in range(destination.chunks):
            size = min(source.words.width, max(0, count - i * source.words.width))
            value = plane[i] if size else 0
            source.words.loads += bool(size)
            row.append(source.words.op('and', value, source.words.mask(size)))
        result.append(tuple(row))
    return tuple(result)


def counter_target(message, parameters, public_key, hash_function=sha256):
    """256-bit ordinary hash blocks for finite diagnostics; exact calls returned."""
    d, q = parameters.degree, parameters.modulus
    bits = 4 * d * (q - 1).bit_length()
    count = (bits + 255) // 256
    # Parameters and length framing distinguish messages and all block inputs.
    prefix = (b'word-psf-target-v1\0'
              + str((d, q, parameters.signed_bits, parameters.norm_bound)).encode() + b'\0'
              + len(public_key).to_bytes(8, 'big') + public_key
              + len(message).to_bytes(8, 'big') + message)
    parts = []
    for block in range(count):
        parts.append(hash_function(prefix + block.to_bytes(8, 'big')).digest())
    raw = bytearray(b''.join(parts)[:(bits + 7) // 8])
    if bits % 8:
        raw[-1] &= (1 << (bits % 8)) - 1
    return bytes(raw), {'hash_calls': count, 'hash_input_bytes': count * (len(prefix) + 8)}


def verify(parameters, public_key, signature, message, word_width):
    """Public component check; callers must not use these toy parameters as crypto."""
    if word_width < 8 or word_width & (word_width - 1):
        raise ValueError("invalid physical word width")
    words = Words(min(word_width, max(8, 4 * parameters.degree)))
    engine = Planes(2 * parameters.degree, parameters.modulus, words)
    d, k = parameters.degree, parameters.signed_bits
    key = engine.decode(public_key, d, engine.bits, take=d)
    if any(engine.inv(engine.less(key, engine.constant(engine.q, engine.bits)))):
        raise ValueError("noncanonical public residue")
    signed = engine.decode(signature, 2 * d, k)
    norm_ok = engine.first_lane_leq(engine.norm(signed), parameters.norm_bound)
    first = engine.decode(signature, 2 * d, k, take=d)
    second = engine.decode(signature, 2 * d, k, start=d, take=d)
    first = engine.signed_modulo(first, parameters.signed_power)
    second = engine.signed_modulo(second, parameters.signed_power)
    image = engine.mod_subtract(product(engine, key, first, parameters), second)
    raw, hash_counts = counter_target(message, parameters, public_key)
    target_engine = Planes(4 * d, parameters.modulus, words)
    candidates = target_engine.decode(raw, 4 * d, target_engine.bits)
    target, target_success = first_accepted(target_engine, candidates, d)
    target = copy_prefix(target_engine, target, engine, d)
    accepted = norm_ok and engine.equal(image, target, d)
    return accepted, dict(alu=words.alu, word_loads=words.loads,
                          effective_word_width=words.width,
                          target_conversion_success=target_success,
                          norm_accepted=norm_ok, **hash_counts)
