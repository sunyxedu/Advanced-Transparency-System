"""Check every small publication prefix, future birth, missing key and deadline."""

from dataclasses import replace
from hashlib import sha256
from itertools import product

from block_lifetime_directory import Publisher, answer
from block_lifetime_archive import Reader, pack_archive


def key(i):
    return i.to_bytes(32, 'big')


def head(t, k):
    return sha256(bytes([t, k])).digest()


def check():
    queries = [key(i) for i in range(5)] + [bytes([255]) * 32]
    alphabet = ((), (0,), (2,), (4,), (0, 2), (0, 4))
    checked = 0
    for stream in product(alphabet, repeat=3):
        frames = [{key(k): head(t, k) for k in keys} for t, keys in enumerate(stream)]
        for width in (1, 2, 3, 5):
            pub = Publisher(width)
            states = [{}]
            for i, f in enumerate(frames, 1):
                pub.append(f)
                states.append(states[-1] | f)
                assert len(pub.roots) - 1 == i // width * width
                for t, root in enumerate(pub.roots):
                    for k in queries:
                        assert answer(root, k, pub.open(t, k)) == states[t].get(k)
            assert len(pub.pending) < width
            before = tuple(pub.roots)
            pub.flush()
            assert tuple(pub.roots[:len(before)]) == before
            for t, root in enumerate(pub.roots):
                assert root.count == len(states[t]) + 1
                for k in queries:
                    assert answer(root, k, pub.open(t, k)) == states[t].get(k)
                    checked += 1
    pub = Publisher(4)
    pub.append({key(2): head(1, 2)})
    pub.flush()
    held = pub.roots[1]
    row, path = pub.open(1, key(1))
    for q, proof in [(key(2), (row, path)), (key(1), (replace(row, following=key(4)), path))]:
        try:
            answer(held, q, proof)
        except ValueError:
            continue
        raise AssertionError('accepted an incorrect authenticated gap')
    # An application may explicitly flush before the window is filled.
    pub.append({key(0): head(2, 0)})
    pub.append({})
    pub.flush()
    assert answer(held, key(0), pub.open(1, key(0))) is None
    for width, method in product((1, 2, 3, 12), ('sqrt', 'linear', 'linear-density')):
        pub = Publisher(width, method=method)
        eager = Publisher(width, eager=True, method=method)
        for t in range(16):
            frame = {key(i): head(t, i) for i in range(0, t, 3 if t % 2 else 2)}
            pub.append(frame)
            eager.append(frame)
        pub.flush()
        eager.flush()
        assert pack_archive(pub) == pack_archive(eager) and pub.joins <= eager.joins
        reader = Reader(pack_archive(pub))
        compact = Reader(pack_archive(pub,catalogue=True))
        for t, root in enumerate(pub.roots):
            assert reader.root(t) == root
            for i in range(18):
                assert compact.root(t)==root
                assert compact.open(t,key(i)) == reader.open(t, key(i)) == pub.open(t, key(i))
    print(checked, 'historical answers plus deadline, early flush, pending and altered-gap checks')


if __name__ == '__main__':
    check()
