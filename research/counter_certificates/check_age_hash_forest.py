"""Compare authenticated mixed writes with separate native row replacements and fresh insertions."""

from hashlib import sha256
import json
from random import Random

from age_hash_forest import Archive, Suite, ranks
from check_causal_graph_log import reject


def tag(i):
    return sha256(i.to_bytes(8,'big')).digest()


def rebuilt(s, data):
    stop = len(data)
    entries = []
    for h in ranks(stop):
        start = stop-(1<<h)
        layer = list(data[start:stop])
        for j in range(1,h+1):
            layer = [s.join(j,a,b) for a,b in zip(layer[::2],layer[1::2],strict=True)]
        entries.append((h,layer[0]))
        stop = start
    top = s.empty
    for h, root in reversed(entries):
        top = s.header(h,root,top)
    return s.root(len(data),top)


def main():
    rng = Random(4871)
    s = Suite(tag(0))
    a, values = Archive(s), []
    points = checks = 0
    for t in range(95):
        n, before = len(values), a.root
        count = min(n, t%8)
        ids = rng.sample(range(n),count)
        updates = [(j,values[j],tag(10000+t*8+i)) for i,j in enumerate(ids)]
        added = [tag(100000+t*10+i) for i in range(t%6)]
        proof = a.batch(updates,added)
        assert s.verify_batch(before,n,updates,added,proof) == a.root
        for j,_,v in updates:
            values[j] = v
        values.extend(added)
        assert a.root == rebuilt(s,values)
        ranks_here = list(ranks(a.count))
        assert sum(1 << h for h in ranks_here) == a.count
        for j in range(a.count):
            actual, path = a.open(j)
            assert actual == values[j]
            s.open(a.root,a.count,j,actual,path)
            age = a.count-1-j
            assert len(path)//32 <= 3*(age+1).bit_length()
            points += 1
        if updates:
            j,old,new = updates[0]
            reject(lambda:s.verify_batch(before,n,[(j,tag(999999),new),*updates[1:]],added,proof))
            reject(lambda:s.verify_batch(before,n,[updates[0],*updates],added,proof))
        reject(lambda:s.verify_batch(before,n,updates,added,proof+b'x'))
        checks += 1
    return dict(batches=checks, exact_current_points=points, rows=len(values), newest_opening_bytes=len(a.open(a.count-1)[1]))


if __name__ == '__main__':
    print(json.dumps(main()))
