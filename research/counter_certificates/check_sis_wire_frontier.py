"""Independent exhaustive comparison of a priced SIS wire, with no timing or claimed attack work factor."""

import json
from math import isqrt

from sis_wire_frontier import archive_budget,least_width,profile,smallest_point


def exact():
    checked = 0
    for nu,stat,b in ((1,8,8),(2,12,16),(3,16,32)):
        for a in range(1,7):
            for d in range(1,7):
                for guaranteed in (False,True):
                    candidate = least_width(nu,a,d,stat,b,1,guaranteed)
                    for ell in range(1,candidate["modulus_bits"]+1):
                        item = profile(nu,ell,a,d,stat,b)
                        passes = (1 << (ell-int(guaranteed)))-1 >= item["sis_bound"]+1
                        assert passes == (ell==candidate["modulus_bits"])
                        checked += 1
        best = smallest_point(nu,stat,b)
        stop = best["first_excluded_digit_sum"]
        for s in range(2,stop+4):
            for a in range(1,s):
                assert least_width(nu,a,s-a,stat,b,1,False)["point_bytes"] >= best["point_bytes"]
    return checked


if __name__ == "__main__":
    cases = [(64,1 << 24),(128,1 << 32),(256,1 << 32),(256,1 << 48)]
    print(json.dumps(dict(independent_scalar_checks=exact(),hash_bits=384,
            strong_sis_hardness_estimated=False,required_modulus_condition="q > beta",
            examples=[archive_budget(nu,n,128) for nu,n in cases],
            larger_modulus_example=archive_budget(256,1 << 32,128,margin=8*isqrt(256)*(256).bit_length()**2)),indent=2))
