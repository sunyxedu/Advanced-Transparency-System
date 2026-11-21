"""Independently enumerate shared cell and two-line openings and price real source table dimensions."""

import argparse
from fractions import Fraction
from itertools import product
import json
from pathlib import Path

from .line_traffic import expected,priced,repetitions
from .packed_trace_opening import frontier


def check():
    q = 4
    cases = 0
    for s in (1,2,3):
        for dual in (False,True):
            actual = [0,0,0]
            n,k = 5,3
            for coins in product(range(q),repeat=2*s):
                xs,ys = set(coins[::2]),set(coins[1::2])
                if dual:
                    slots = sorted(xs)+sorted(q+y for y in ys)
                    siblings = len(list(frontier(2*q,slots)))
                    payload = len(xs)*(2*n+3*k)+len(ys)*2*(n+k)
                else:
                    slots = [x*q+y for x,y in product(range(q),repeat=2) if x in xs or y in ys]
                    siblings = len(list(frontier(q*q,slots)))
                    payload = len(slots)*(n+k)
                for i,value in enumerate((len(slots),siblings,payload+32*siblings)):
                    actual[i] += value
                cases += 1
            assert tuple(Fraction(x,q**(2*s)) for x in actual) == expected(q,2,2,n,k,s,dual=dual)
    for error in (Fraction(1,4),Fraction(3,16),Fraction(15,16)):
        for target in (1,16,64,128):
            s = repetitions(error,target)
            assert error**s <= Fraction(1,1 << target) < error**(s-1)
    return cases


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("reports",nargs="*",type=Path)
    a = p.parse_args()
    result = dict(enumerated_layout_challenges=check(),original_cases={})
    for path in a.reports:
        row = json.loads(path.read_bytes())
        w = row["word_width"]
        nx = 1 << ((w.bit_length()-1)//2)
        samples = []
        for atom in row["atoms"]:
            n,k = atom["ordinary_tables"],atom["product_tables"]
            samples.append({name:priced(atom["grid_side"],nx,w//nx,n,k,128,dual)
                            for name,dual in (("cell",False),("two_lines",True))})
        result["original_cases"][row["origin"]] = samples
    print(json.dumps(result,indent=2))
