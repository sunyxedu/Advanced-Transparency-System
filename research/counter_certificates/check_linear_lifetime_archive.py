"""Check each old root, missing key, dense region and reconstructed sparse region."""

from itertools import product
from random import Random
from tempfile import TemporaryFile

from linear_lifetime_disk import Disk, pack_seekable

from check_lifetime_transpose import lifetimes, token
from lifetime_transpose import check_birth, verify
from linear_lifetime_archive import LinearHistory, split_parts


def check():
    intervals = 0
    for n in range(1,25):
        for width in range(1,n+2):
            for a in range(n):
                for b in range(a+1,n+1):
                    macro,local = split_parts(n,width,[(a,b,0,1)])
                    assert len(macro)+sum(map(len,local)) <= 3
                    for t in range(n):
                        i,j = divmod(t,width)
                        active = sum(lo<=i<hi for lo,hi,_,_ in macro)+sum(lo<=j<hi for lo,hi,_,_ in local[i])
                        assert active == (a<=t<b)
                    intervals += 1
    rng = Random(437)
    keys = [token(k) for k in range(25)]
    checked = 0
    dense = sparse = 0
    for sizes in [(),*(product((0,1,2), repeat=3)),(23,2,0,1,12,1,24,0)*3]:
        frames = [{k:token((t,k)) for k in rng.sample(keys,q)} for t,q in enumerate(sizes)] or [{}]
        hist = LinearHistory(len(frames),iter(lifetimes(frames)))
        old = tuple(hist.roots)
        archived = LinearHistory.unpack(hist.pack())
        assert tuple(archived.roots) == old
        with TemporaryFile() as file:
            file.write(pack_seekable(hist))
            file.flush()
            disk = Disk(file)
            for t,root in enumerate(old):
                assert disk.root(t) == root
                for k in keys:
                    assert disk.open(t,k) == archived.open(t,k)
                    assert disk.birth_open(k) == archived.birth_open(k)
        state = {}
        for block in archived.blocks:
            dense += bool(block.retained)
            sparse += not block.retained
        for t,frame in enumerate(frames):
            state.update(frame)
            for k in keys:
                proof = archived.open(t,k)
                birth = check_birth(len(hist.keys),hist.births.root(),k,archived.birth_open(k))
                assert (birth is not None and birth<=t) == (k in state)
                assert (verify(old[t],k,proof) if proof else None) == state.get(k)
                checked += 1
    assert dense and sparse
    print(intervals, 'interval splits;', checked, 'old key lookups;',dense,sparse,'retained/rebuilt blocks')


if __name__ == '__main__':
    check()
