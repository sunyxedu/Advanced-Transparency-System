"""Minimize the specified SIS fixed-width position wire over gadget widths, with explicit prime brackets."""

from math import isqrt

from delayed_run_schedule import Clock
from immutable_run_forest import capacity_ladder
from packed_digit_runs import require


def profile(nu, ell, a, d, stat, b, message_bytes=32):
    w = nu*((ell+a-1)//a)
    m = w+(nu*ell+2*stat+2*w.bit_length()+d-1)//d
    bound = 2*m*w*((1 << a)-1)*((1 << d)-1)
    point = (b-1)*m*bound**2*message_bytes*255
    transported = (3*b-2)*m*bound**2*message_bytes*255
    square = m*transported**2 + message_bytes*255**2
    beta = isqrt(square)
    beta += int(beta*beta != square)
    width = (point.bit_length()+8)//8
    return dict(dimension=nu,modulus_bits=ell,gadget_bits=a,trapdoor_bits=d,preimage_width=m,
                map_bound=bound,point_bound=point,sis_bound=beta,point_bytes=m*width)


def least_width(nu, a, d, stat, b, margin, certified_prime):
    # At an admissible width the bound is nondecreasing in ell. A jump past
    # intermediate widths therefore discards only widths already known to fail.
    ell = 2*(a+d)+1
    while True:
        result = profile(nu,ell,a,d,stat,b)
        required = margin*result["sis_bound"]
        want = (required+1).bit_length()+int(certified_prime)
        if ell >= want:
            return result
        ell = want


def smallest_point(nu, stat, b, margin=1, *, certified_prime=False):
    require(nu > 0 and stat > 0 and b >= 2 and margin >= 1, "invalid wire objective")
    seed = max(1,nu.bit_length())
    best = least_width(nu,seed,seed,stat,b,margin,certified_prime)
    attempts = 0
    total = 2
    # q>beta>t^2 and t>=gr give m>8nu. The fixed coordinate width
    # exceeds 2(a+d) bits for b>=2, even before byte alignment.
    while 16*nu*total < 8*best["point_bytes"]:
        for a in range(1,total):
            result = least_width(nu,a,total-a,stat,b,margin,certified_prime)
            attempts += 1
            if (result["point_bytes"],result["modulus_bits"]) < (best["point_bytes"],best["modulus_bits"]):
                best = result
        total += 1
    return dict(**best,enumerated_digit_pairs=attempts,first_excluded_digit_sum=total)


def archive_budget(nu, n, stat, digest_bits=384, margin=1):
    sizes = capacity_ladder(n)
    clocks = [Clock(m,v//m) for m,v in zip(sizes,sizes[1:])]
    upper = max(max(c.b,c.header_size) for c in clocks)
    rank_count = len(clocks)
    lower = smallest_point(nu,stat,upper,margin)
    feasible = smallest_point(nu,stat,upper,margin,certified_prime=True)
    public_residues = public_short = 0
    m = feasible["preimage_width"]
    for h in range(upper.bit_length()):
        b = 1 << h
        public_residues += (3*b-1)*nu*m + b*nu*32
        public_short += b*h*m*m + b*(h+1)*m*32
    return dict(horizon=n,statistical_bits=stat,largest_public_arity=upper,lookup_ranks=rank_count,
                optimistic=lower,prime_guaranteed=feasible,
                original_merkle_sibling_bytes=((n-1).bit_length()*digest_bits+7)//8,
                best_worst_lookup_witness_bytes_at_least=2*rank_count*lower["point_bytes"],
                verifier_dense_macs_per_rank=2*nu*(m+32),
                public_residue_entries=public_residues,public_short_entries=public_short,
                full_public_bits_without_metadata=public_residues*feasible["modulus_bits"]+
                        public_short*(2*feasible["map_bound"]+1).bit_length())
