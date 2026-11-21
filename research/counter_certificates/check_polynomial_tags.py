"""Exhaust the projected polynomial collision law and check full-key historical queries under aliases."""

from pathlib import Path
from random import Random
import sys

import balanced_history as balanced
from check_repeat_directory import atom
from repeat_directory import degree_profile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from geometric_history.binary_field import BinaryField
from geometric_history.polynomial_tags import PolynomialTag


def main():
    field = BinaryField(0x13)
    tests = 0
    for delta in range(1,1 << 9):
        coeffs = [delta & 15,(delta >> 4) & 15,delta >> 8]
        roots = sum((field.mul(field.mul(coeffs[2],a)^coeffs[1],a)^coeffs[0]) == 0 for a in range(16))
        collided = 0
        for alpha in range(16):
            for beta in range(1,16):
                f = PolynomialTag(9,2,field,alpha,beta)
                collided += f.evaluate(7) == f.evaluate(7^delta)
                tests += 1
        assert roots <= 2 and collided == 15*roots+(16-roots)*3
    rng = Random(65)
    field = BinaryField(0x1100b)
    w,t = 1024,8
    labels = tuple(PolynomialTag(w,t,field,rng.randrange(field.size),rng.randrange(1,field.size)) for _ in range(2))
    p = degree_profile(w,6,t,batch_repeats=True,polynomial_tags=labels)
    all_keys = [rng.getrandbits(w) for _ in range(576)]
    seen = {}
    for k in all_keys:
        seen.setdefault(labels[0].evaluate(k),[]).append(k)
    alias = next(group for group in seen.values() if len(group)>=2)
    arc,observed = balanced.Archive(p,Random(13)),{}
    count = 0
    for i in range(115):
        keys = list(dict.fromkeys([*rng.sample(all_keys,7),*alias[:2]]))
        n = atom(i)
        before = arc.root
        step = arc.add([(k,n) for k in keys])
        assert balanced.verify(p,before,[(k,n.ref) for k in keys],step) == arc.root
        for k in keys: observed.setdefault(k,[]).append(i)
        for k in (keys[0],*alias[:2],0):
            proof = arc.open(k,0,i+1,False)
            result = balanced.read(p,arc.root,k,0,i+1,False,proof)
            assert [pos for pos,_ in result] == observed.get(k,[])
            count += 1
    print(tests,"exact finite tag comparisons,",count,"historical openings with full-key aliases")


if __name__ == "__main__":
    main()
