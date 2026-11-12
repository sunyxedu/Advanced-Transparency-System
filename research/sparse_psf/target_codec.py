"""Finite reference for target conversion and conditional oracle lifting.

Callers supply candidate integers representing independent uniform bit chunks.
This module provides no hash function, random generator, signature, or secure
parameter selection. It checks the finite distribution interface used by the
local asymptotic PSF derivation.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Target:
    coefficients: tuple[int, ...]
    accepted: bool


@dataclass(frozen=True)
class Lift:
    candidates: tuple[int, ...]
    attempts: int
    fallback: bool


def _shape(modulus: int, degree: int) -> tuple[int, int]:
    if type(modulus) is not int or modulus < 2:
        raise ValueError("modulus must be an integer at least two")
    if type(degree) is not int or degree < 1:
        raise ValueError("degree must be a positive integer")
    return 1 << (modulus - 1).bit_length(), 4 * degree


def _pool(modulus: int, degree: int, candidates: tuple | list) -> tuple[int, ...]:
    radix, count = _shape(modulus, degree)
    if not isinstance(candidates, (tuple, list)) or len(candidates) != count:
        raise ValueError("candidate buffer must contain exactly four times the degree")
    if any(type(x) is not int or not 0 <= x < radix for x in candidates):
        raise ValueError("candidate does not encode a fixed-width bit chunk")
    return tuple(candidates)


def _target(modulus: int, target: tuple | list) -> tuple[int, ...]:
    if not isinstance(target, (tuple, list)):
        raise ValueError("target must be a finite coefficient buffer")
    _shape(modulus, len(target))
    if any(type(x) is not int or not 0 <= x < modulus for x in target):
        raise ValueError("target coefficient is out of range")
    return tuple(target)


def decode_candidates(modulus: int, degree: int, candidates: tuple | list) -> Target:
    """Select the first degree accepted chunks, or the zero target on failure."""
    values = _pool(modulus, degree, candidates)
    chosen = tuple(x for x in values if x < modulus)[:degree]
    if len(chosen) != degree:
        return Target((0,) * degree, False)
    return Target(chosen, True)


def lift_candidates(
    modulus: int, target: tuple | list, candidates: tuple | list
) -> tuple[int, ...] | None:
    """Retarget a successful buffer while preserving its other information."""
    wanted = _target(modulus, target)
    values = _pool(modulus, len(wanted), candidates)
    positions = [i for i, x in enumerate(values) if x < modulus]
    if len(positions) < len(wanted):
        return None
    result = list(values)
    for i, coefficient in zip(positions, wanted):
        result[i] = coefficient
    return tuple(result)


def bounded_lift(
    modulus: int, target: tuple | list, candidate_buffers: tuple | list
) -> Lift:
    """Try degree-squared supplied buffers, then use a valid canonical lift.

    With independent uniform buffers, failure has probability e_hash**(d*d).
    Validating unused buffers keeps the reference input domain fixed.
    """
    wanted = _target(modulus, target)
    degree = len(wanted)
    cap = degree * degree
    if not isinstance(candidate_buffers, (tuple, list)) or len(candidate_buffers) != cap:
        raise ValueError("the lift requires exactly degree-squared candidate buffers")
    buffers = tuple(_pool(modulus, degree, x) for x in candidate_buffers)
    for attempt, candidates in enumerate(buffers, 1):
        result = lift_candidates(modulus, wanted, candidates)
        if result is not None:
            return Lift(result, attempt, False)
    return Lift(wanted + (0,) * (3 * degree), cap, True)
