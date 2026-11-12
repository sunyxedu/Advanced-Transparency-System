"""Complete finite equation/norm check with prehash and explicit NTT circuits.

No secure keys/sampler, erasure, parameter estimate or production log API.
Public circuit setup is supplied separately and its costs remain charged.
"""

from .multiplication_circuit import CircuitPlanes
from .packed_target import counter_target, first_accepted
from .word_verifier import Planes, Words, copy_prefix, product


def verify(parameters, circuits, public_key, signature, message, word_width, context=b''):
    if word_width < 8 or word_width & (word_width - 1):
        raise ValueError("invalid physical word width")
    words = Words(min(word_width, max(8, 4 * parameters.degree)))
    engine = CircuitPlanes(2 * parameters.degree, parameters.modulus, words, circuits, word_width)
    d, k = parameters.degree, parameters.signed_bits
    key = engine.decode(public_key, d, engine.bits, take=d)
    if any(engine.inv(engine.less(key, engine.constant(engine.q, engine.bits)))):
        raise ValueError("noncanonical public residue")
    signed = engine.decode(signature, 2 * d, k)
    norm_ok = engine.first_lane_leq(engine.norm(signed), parameters.norm_bound)
    first = engine.signed_modulo(engine.decode(signature, 2 * d, k, take=d), parameters.signed_power)
    second = engine.signed_modulo(engine.decode(signature, 2 * d, k, start=d, take=d), parameters.signed_power)
    image = engine.mod_subtract(product(engine, key, first, parameters), second)
    raw, hash_counts = counter_target(message, parameters, public_key, context)
    target_engine = Planes(4 * d, parameters.modulus, words)
    candidates = target_engine.decode(raw, 4 * d, target_engine.bits)
    target, target_success = first_accepted(target_engine, candidates, d)
    target = copy_prefix(target_engine, target, engine, d)
    accepted = norm_ok and engine.equal(image, target, d)
    return accepted, dict(alu=words.alu, word_loads=words.loads,
                          physical_word_width=word_width, effective_lane_width=words.width,
                          target_conversion_success=target_success, norm_accepted=norm_ok,
                          narrow_circuit_gates=len(circuits.narrow.gates),
                          wide_circuit_gates=len(circuits.wide.gates), **hash_counts)
