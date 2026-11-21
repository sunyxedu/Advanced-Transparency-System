"""Create an independent public signed-residue setup and check exact supported range powers."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from math import gcd, prod
from pathlib import Path
from secrets import randbelow
from subprocess import check_output
from types import SimpleNamespace

from Crypto.Util.number import getPrime

from check_static_rsa_vector import read
from delayed_run_schedule import Span
import signed_run_support as support


def safe_prime(bits):
    return int(check_output(["openssl", "prime", "-generate", "-safe", "-bits", str(bits)]))


def create(path, count):
    if count < 1 or count.bit_count() != 1:
        raise ValueError("setup capacity must be a power of two")
    with ThreadPoolExecutor(max_workers=2) as pool:
        p, q = pool.map(safe_prime, (1024,1024))
    while p == q or (p*q).bit_length() < 2048:
        q = safe_prime(1024)
    modulus = p*q
    while True:
        x = 1+randbelow(modulus-1)
        y = pow(x, 2, modulus)
        base = min(y, modulus-y)
        if base > 1 and gcd(x,modulus) == 1:
            break
    primes = set()
    while len(primes) < count:
        primes.add(getPrime(257))
    public = dict(group="signed-safe-blum-v1", modulus=modulus, base=base, primes=sorted(primes))
    with path.open("x") as out:
        json.dump(public, out, separators=(",", ":"))


def check(be):
    assert isinstance(be, support.SignedVector)
    b = 16
    p = SimpleNamespace(backend=be, context=sha256(b"signed-support-geometry").digest(),
                        support_bits=128, degree=lambda _rank: b)
    rows = [sha256(bytes([i])).digest() for i in range(b)]
    checks = zeros = mutations = 0
    for h in range(b.bit_length()):
        width = 1 << h
        for start in range(0,b,width):
            span = Span(start, h)
            job = support.SupportJob(p, 1, 0, start, width, rows.__getitem__)
            while job.receipt is None:
                job.step()
            evidence = list(job.receipt) if h else [rows[start]]
            z = support.check(p,1,0,span,be.wire(job.c),evidence)
            local = be.primes[start:start+width]
            all_local = prod(local)
            a = sum(int.from_bytes(rows[start+i], "big")*(all_local//e) for i,e in enumerate(local))
            outside = prod(be.primes[:start]+be.primes[start+width:b])
            assert z == be.normalize(pow(be.base,a,be.modulus))
            assert be.normalize(pow(z,outside,be.modulus)) == job.c
            assert job.position == 2*width
            for j in range(b):
                if not start <= j < start+width:
                    old = pow(z,outside//be.primes[j],be.modulus)
                    assert be.normalize(pow(old,be.primes[j],be.modulus)) == job.c
                    zeros += 1
            if h:
                altered = list(evidence)
                altered[0] = be.wire(1)
                try:
                    support.check(p,1,0,span,be.wire(job.c),altered)
                except ValueError:
                    mutations += 1
                else:
                    raise AssertionError("accepted an incorrect group power")
            checks += 1
    try:
        be.unit((be.modulus-1).to_bytes(be.width, "big"))
    except ValueError:
        pass
    else:
        raise AssertionError("accepted a noncanonical group element")
    return dict(setup=be.identity.hex(), checked_dyadic_ranges=checks, transported_zero_openings=zeros,
                incorrect_power_or_encoding_rejected=mutations+1)


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("parameters", type=Path)
    args.add_argument("--create", type=int)
    opts = args.parse_args()
    if opts.create is not None:
        create(opts.parameters, opts.create)
    print(json.dumps(check(read(opts.parameters)), indent=2))
