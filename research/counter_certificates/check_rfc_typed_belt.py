"""Match every typed prefix to ordinary SHA trees, including noncanonical accepted shapes."""

import json
from collections import Counter
from dataclasses import replace
from hashlib import sha256

from rank_page_cover import Directory
from rfc_typed_belt import (Bridge, Increment, Item, Stream, TypedBelt, commitment, joined,
                            original_root, verify_increment)


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('accepted changed chronological evidence')


def check(n=4096):
    stats = Counter()
    for stream in Stream:
        belt, direct = TypedBelt(stream), Directory(stream.tree, True)
        assert original_root(stream, 0, belt.root, belt.bridge()) == direct.root()
        for i in range(n):
            value = sha256(b'fixture' + (i % 101).to_bytes(4, 'big')).digest()
            previous = belt.root
            proof = belt.append_leaf(value)
            assert verify_increment(stream, i, previous, value, proof) == belt.root
            direct.append_leaf(value)
            bridge = belt.bridge()
            assert original_root(stream, i+1, belt.root, bridge) == direct.root()
            offset = 0
            cut = direct.at(i+1)
            for item in bridge.pieces:
                assert item.digest == cut.subroot(offset, item.count)
                offset += item.count
            stats['prefixes'] += 1
            stats['max_step_pieces'] = max(stats['max_step_pieces'], len(proof.prior)+1)
            stats['max_bridge_pieces'] = max(stats['max_bridge_pieces'], len(bridge.pieces))
            if i and i % 113 == 1:
                for bad in (replace(proof, old_program=b''), replace(proof, new_program=b'\x01'),
                            replace(proof, prior=proof.prior+(proof.prior[0],)),
                            replace(proof, prior=(replace(proof.prior[0], digest=bytes(32)),)+proof.prior[1:])):
                    reject(verify_increment, stream, i, previous, value, bad)
                    stats['rejections'] += 1
                reject(original_root, stream, i+1, previous, bridge)
                reject(original_root, stream, i+1, belt.root,
                       replace(bridge, pieces=tuple(replace(p, perfect=False) for p in bridge.pieces)))
                stats['rejections'] += 2
    # A legal non-MMB grouping at length 4. Its typed bag cannot be supplied as one perfect block.
    stream = Stream.RAW
    leaves = [Item(1, True, stream.tree.leaf(bytes([i]))) for i in range(4)]
    p = joined(stream, leaves[0], leaves[1])
    three = joined(stream, p, leaves[2])
    old = commitment(stream, three)
    step = Increment((three,), b'\x00', b'\x00\x00\x01')
    new = verify_increment(stream, 3, old, leaves[3].digest, step)
    crooked = joined(stream, three, leaves[3])
    assert not crooked.perfect and crooked.count == 4 and commitment(stream, crooked) == new
    reject(original_root, stream, 4, new, Bridge((Item(4, True, crooked.digest),), b'\0'))
    reject(original_root, stream, 4, new, Bridge((crooked,), b'\0'))
    normal = joined(stream, p, joined(stream, leaves[2], leaves[3])).digest
    assert original_root(stream, 4, new, Bridge((p, *leaves[2:]), b'\0\0\1\0\1')) == normal
    # The middle size-two piece is perfect but starts at ordinal one.
    middle = joined(stream, leaves[1], leaves[2])
    off = joined(stream, joined(stream, leaves[0], middle), leaves[3])
    reject(original_root, stream, 4, commitment(stream, off),
           Bridge((leaves[0], middle, leaves[3]), b'\0\0\1\0\1'))
    stats['rejections'] += 3
    return dict(stats)


if __name__ == '__main__':
    print(json.dumps(check()))
