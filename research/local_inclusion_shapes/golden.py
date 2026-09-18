"""Native u64 fixtures from the full-tree oracle, not the direct path code."""
import json
from pathlib import Path
import random
import model

HERE = Path(__file__).resolve().parent
CAPACITY = ((1 << 64)-1)//8-1


def main():
    rng = random.Random(19092026)
    sizes = {1,2,3,4,7,8,9,12,13,129,7859730850,CAPACITY-1,CAPACITY}
    for bits in (16,20,32,40,60):
        sizes.update({(1 << bits)-1,1 << bits,(1 << bits)+1,
                      3*(1 << (bits-1))-1,(1 << bits)+rng.getrandbits(bits)})
    for ranges in (12,24):
        sizes.add(2*((1 << (2*ranges))-1)//3-1)
    rows = []
    for n in sorted(sizes):
        assert n <= CAPACITY
        for mode,c in (('flat',8),('nested',0),('nested',8)):
            root = model.prior.root(n,2,mode,c)
            for r in sorted({1,2,3,8,256,65536,n//2,n}):
                if not 1 <= r <= n:
                    continue
                path = model.oracle(root,n-r)
                rows.append({'n':n,'index':n-r,'mode':mode,'flat_limit':c,
                             'path':[[s.start,s.end,s.left] for s in path]})
    target = HERE/'native/fixtures/paths.json'
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(rows,separators=(',',':'))+'\n')
    print(f'Wrote {len(rows)} independent u64 path fixtures.')


if __name__ == '__main__':
    main()
