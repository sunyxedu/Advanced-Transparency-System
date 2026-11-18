"""Exact original-root and work checks for the band-sampled bitmap archive."""

from hashlib import sha256
import json
from random import Random
from unittest import TestCase

from banded_bitmap_archive import BandedArchive
from live_row_bitmap import Archive, Bitmap


class CountedBitmap(Bitmap):
    def __init__(self, capacity, page_bits):
        self.joins = self.leaves = 0
        super().__init__(sha256(b"banded-archive checks").digest(), capacity, page_bits)

    def join(self, left, right):
        self.joins += 1
        return super().join(left, right)

    def leaf(self, word):
        self.leaves += 1
        return super().leaf(word)


def retained(tree):
    versions = bits = latest = 0
    stack = [tree] if tree else []
    while stack:
        node = stack.pop()
        versions += len(node.versions) if node.versions is not None else 0
        bits += node.routes.size if node.routes else 0
        latest += int(node.latest is not None)
        stack.extend(child for child in node.children if child is not None)
    return versions, bits, latest


def compare(height, page_bits, bands):
    checks = TestCase()
    pages = 1 << height
    bitmap = CountedBitmap(pages*page_bits, page_bits)
    reference, archive = Archive(bitmap), BandedArchive(bitmap, bands)
    roots = [reference.head]
    remaining = list(range(bitmap.capacity))
    rng = Random(897+height)
    rng.shuffle(remaining)
    step = 0
    while remaining:
        step += 1
        old = archive.head
        identifiers = []
        for _ in range(min(len(remaining), 1+step%6)):
            row = remaining.pop()
            reference.consume(row)
            archive.consume(row)
            identifiers.append(row)
            with checks.assertRaises(ValueError):
                archive.consume(row)
        with checks.assertRaises(ValueError):
            archive.detach()
        opening = archive.open(old, identifiers)
        assert opening == reference.open(old, identifiers)
        root = archive.publish()
        assert reference.publish() == root == archive.publish()
        with checks.assertRaises(ValueError):
            archive.consume(identifiers[0])
        bitmap.verify(old, root, identifiers, opening, consume=True)
        roots.append(root)
    versions, routing, _ = retained(archive.tree)
    assert versions == max(1, len(archive.heights))*archive.count
    assert routing == height*archive.count
    archive.detach()
    assert retained(archive.tree) == (versions, routing, 0)
    with checks.assertRaises(ValueError):
        archive.publish()
    with checks.assertRaises(ValueError):
        archive.consume(0)
    with checks.assertRaises(KeyError):
        archive.open(bytes(32), [])
    openings = 0
    for root in roots:
        for rows in ([], [0], [bitmap.capacity-1],
                     rng.sample(range(bitmap.capacity), min(bitmap.capacity, 7))):
            assert archive.open(root, rows) == reference.open(root, rows)
            openings += 1
    return openings


def dense(height, bands):
    page_bits = 1 << (height+1).bit_length()
    bitmap = CountedBitmap(page_bits << height, page_bits)
    archive, reference = BandedArchive(bitmap, bands), Archive(bitmap)
    for page in range(1 << height):
        for bit in range(height+1):
            if ((2*page+1) >> bit) & 1:
                archive.consume(page_bits*page+bit)
                reference.consume(page_bits*page+bit)
    target = archive.publish()
    assert target == reference.publish()
    # Every page hash at this cut is old. Release every current cache before reading it.
    for page in range(1 << height):
        archive.consume(page_bits*(page+1)-1)
    archive.publish()
    archive.detach()
    expected = sum((1 << width)-1-width for width in archive.heights)
    for page in range(1 << height):
        row = page_bits*(page+1)-1
        bitmap.joins = 0
        proof = archive.open(target, [row])
        assert bitmap.joins == expected
        assert proof == reference.open(target, [row])
        assert len(proof.siblings) == height
        bitmap.verify(target, target, [row], proof, consume=False)
    return (1 << height), expected


def check():
    cases = reads = paths = 0
    for height in range(8):
        for bands in range(1, max(1, height)+1):
            reads += compare(height, 4, bands)
            opened, _ = dense(height, bands)
            paths += opened
            cases += 1
    return dict(geometries=cases, old_multiproofs=reads, dense_old_paths=paths)


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
