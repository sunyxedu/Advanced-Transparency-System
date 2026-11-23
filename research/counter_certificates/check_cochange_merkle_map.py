"""Check sparse persistent AVL publication, historic queries and failed detached openings."""

from random import Random
import json

from cochange_merkle_map import EMPTY, Session
import external_prefix_caps as caps


def main():
    rng = Random(614)
    store, known, head = {}, {}, EMPTY
    snapshots = []
    tested = rejections = 0
    for step in range(1200):
        affected = sorted(rng.sample(range(180), rng.randrange(1, 27)))
        changes = []
        for k in affected:
            old = known.get(k)
            new = None if old is not None and rng.randrange(3) == 0 else rng.randbytes(12)
            changes.append((k, old, new))
            if new is None:
                known.pop(k)
            else:
                known[k] = new
        writer = Session(store=store)
        out = writer.update(head, changes)
        proof = caps.decode(caps.encode(writer.emitted))
        reader = Session(proof=proof)
        assert reader.update(head, changes) == out
        reader.finish()
        check = Session(store=store)
        assert list(check.enumerate(out)) == sorted(known.items()) and out.count == len(known)
        if proof and step % 25 == 0:
            changed = [list(v) for v in proof]
            changed[0][2] += b"!"
            try:
                Session(proof=changed).update(head, changes)
            except ValueError:
                rejections += 1
            else:
                raise AssertionError("accepted corrupted historical node")
        head = out
        tested += len(changes)
        if step % 13 == 0:
            snapshots.append((out, dict(known)))
    for old, values in snapshots:
        for key in range(180):
            writer = Session(store=store)
            value = writer.find(old, key)
            reader = Session(proof=caps.decode(caps.encode(writer.emitted)))
            assert value == values.get(key) == reader.find(old, key)
            reader.finish()
    print(json.dumps(dict(releases=1200, changed_values=tested, old_lookup_proofs=len(snapshots) * 180,
                          rejections=rejections)))


if __name__ == "__main__":
    main()
