"""Compare the public all-opening recurrence with independent products and actual RSA verification."""

import argparse
from hashlib import sha256
import json
from math import gcd, prod
from pathlib import Path
from secrets import randbelow

from Crypto.PublicKey import RSA
from Crypto.Util.number import getPrime

from static_rsa_vector import StaticVector


def create(path, size):
    key = RSA.generate(2048)
    primes = set()
    while len(primes) < size:
        e = getPrime(257)
        if gcd(e, (key.p - 1) * (key.q - 1)) == 1:
            primes.add(e)
    while True:
        base = pow(2 + randbelow(key.n - 3), 2, key.n)
        if base > 1 and gcd(base, key.n) == 1:
            break
    public = dict(modulus=key.n, base=base, primes=sorted(primes))
    with path.open("x") as out:
        json.dump(public, out, separators=(",", ":"))


def read(path):
    public = json.loads(path.read_text())
    group = public.pop("group", None)
    if group == "signed-safe-blum-v1":
        from signed_run_support import SignedVector
        return SignedVector(**public)
    if group is not None:
        raise ValueError("unknown public RSA group")
    return StaticVector(**public)


def check(params):
    opened = controls = 0
    for size in params.bases:
        if size > 16:
            continue
        rows = tuple(sha256(b"static-row" + i.to_bytes(4, "big")).digest() for i in range(size))
        sealed = params.prepare(rows)
        primes = params.primes[:size]
        values = [int.from_bytes(row, "big") for row in rows]
        product = prod(primes)
        exponent = sum(v * (product // e) for v, e in zip(values, primes, strict=True))
        assert params.wire(pow(params.base, exponent, params.modulus)) == sealed.commitment
        for i, (row, proof) in enumerate(zip(rows, sealed.openings, strict=True)):
            direct = (exponent - values[i] * (product // primes[i])) // primes[i]
            assert params.wire(pow(params.base, direct, params.modulus)) == proof
            params.check(size, i, row, sealed.commitment, proof)
            opened += 1
            try:
                params.check(size, i, sha256(row).digest(), sealed.commitment, proof)
            except ValueError:
                controls += 1
            else:
                raise AssertionError("accepted another row")
    return dict(public_fingerprint=params.identity.hex(), modulus_bits=params.modulus.bit_length(),
                checked_openings=opened, changed_rows_rejected=controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("public_parameters", type=Path)
    parser.add_argument("--create", type=int, help="generate this power-of-two capacity into a new file")
    args = parser.parse_args()
    if args.create:
        if args.create < 1 or args.create.bit_count() != 1:
            parser.error("capacity must be a positive power of two")
        create(args.public_parameters, args.create)
    print(json.dumps(check(read(args.public_parameters)), indent=2))
