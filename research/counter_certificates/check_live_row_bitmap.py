"""Exact shape and historical opening checks on legal raw records."""

import json
from dataclasses import replace
from hashlib import sha256
from random import Random

import check_selective_raw as raw
from live_row_bitmap import Archive, Bitmap, Opening


def rejects(f):
    try:
        f()
    except ValueError:
        return
    raise AssertionError("unexpected acceptance")


def explicit_root(bitmap, spent):
    words = [0]*(bitmap.capacity//bitmap.page_bits)
    for i in spent:
        page, bit = divmod(i, bitmap.page_bits)
        words[page] |= 1 << bit
    layer = [bitmap.leaf(word) for word in words]
    while len(layer) > 1:
        layer = [bitmap.join(layer[i], layer[i+1]) for i in range(0, len(layer), 2)]
    return layer[0]


def historical():
    rng, checks = Random(1021), 0
    for capacity in (1, 4, 16, 128):
        bits = 1
        while bits <= capacity:
            bitmap = Bitmap(bytes(32), capacity, bits)
            archive = Archive(bitmap)
            order = list(range(capacity))
            rng.shuffle(order)
            cuts = [(archive.head, frozenset())]
            seen = set()
            while len(seen) < capacity:
                old = archive.head
                batch = order[len(seen):len(seen)+rng.randrange(1, 13)]
                opening = archive.open(old, batch)
                for ordinal in batch:
                    archive.consume(ordinal)
                seen.update(batch)
                head = archive.publish()
                assert head == explicit_root(bitmap, seen)
                bitmap.verify(old, head, reversed(batch), opening, consume=True)
                rejects(lambda: bitmap.verify(old, head, batch+[batch[0]], opening, consume=True))
                rejects(lambda: bitmap.verify(old, head, batch, replace(opening, words=opening.words+(0,)),
                                              consume=True))
                rejects(lambda: archive.consume(batch[0]))
                cuts.append((head, frozenset(seen)))
            assert archive.publish() == cuts[-1][0] and archive.last_nodes == 0
            for root, spent in cuts:
                bitmap.verify(root, root, (), Opening((), ()), consume=True)
                for i in range(capacity):
                    opening = archive.open(root, [i])
                    def read():
                        return bitmap.verify(root, root, [i], opening, consume=False)
                    if i in spent:
                        rejects(read)
                    else:
                        read()
                    rejects(lambda: bitmap.verify(root, root, [i],
                                                  replace(opening, siblings=opening.siblings+(bytes(32),)),
                                                  consume=False))
                    checks += 1
            bits *= 2
    return checks


class Trace(raw.Replay):
    def __init__(self, suite):
        self.spent, self.writes, self.latest = [], [], {}
        super().__init__(suite, raw.decode_labels)

    def install(self, row):
        slot = row['slot']
        if slot in self.latest:
            self.spent.append(self.latest[slot])
        self.writes.append(slot)
        self.latest[slot] = self.rows.count
        self.rows.append_leaf(self.suite.rows.leaf(raw.canonical(row)))


def path_count(addresses, limit):
    touched = set()
    for address in addresses:
        node = limit+address
        while node:
            touched.add(node)
            node //= 2
    return len(touched)


def legal_family(size, epochs, bits):
    suite = raw.example_suite()
    keys = sorted((raw.key_for(suite.config['mapper_id'], label), label)
                  for label in (i.to_bytes(4, 'big') for i in range(size)))
    assert len(set(key for key, _ in keys)) == size
    blobs = [raw.encode_record([label]) for _, label in reversed(keys)]
    trace = Trace(suite)
    for blob in blobs:
        trace.append(blob)
    assert [trace.latest[i+2] for i in range(size)] == list(range(3, 3*size+1, 3))
    capacity = 1 << (5*size+1).bit_length()
    bitmap = Bitmap(sha256(b'legal-family').digest(), capacity, bits)
    archive = Archive(bitmap)
    for old in trace.spent:
        archive.consume(old)
    archive.publish()
    packed = direct = 0
    slot_capacity = 1 << (size+1).bit_length()
    for e in range(epochs):
        start = len(trace.spent)
        first = len(trace.writes)
        for i in range(e, size, epochs):
            trace.append(blobs[i])
        retired = trace.spent[start:]
        assert retired[1::2] == [3*(i+1) for i in range(e, size, epochs)]
        for position in retired:
            archive.consume(position)
        archive.publish()
        count = path_count({r//bits for r in retired}, capacity//bits)
        assert count == archive.last_nodes
        packed += count
        direct += path_count(trace.writes[first:], slot_capacity)
    assert trace.rows.count == 5*size+2
    lower_packed = epochs*size//bits if epochs < bits else size*(epochs//bits).bit_length()
    assert packed >= lower_packed and direct >= size*epochs.bit_length()
    upper_packed = sum(min(2*size, epochs*((capacity//bits) >> j)) for j in range(bitmap.height+1))
    assert packed <= upper_packed
    return dict(keys=size, publications=epochs, page_bits=bits, packed_nodes=packed,
                slot_nodes=direct, packed_lower=lower_packed, packed_upper=upper_packed)


if __name__ == '__main__':
    examples = [legal_family(128, e, b) for e in (1, 4, 16, 64, 128) for b in (1, 8, 32)]
    print(json.dumps(dict(historical_bits=historical(), legal_overwrite_suffixes=examples), sort_keys=True))
