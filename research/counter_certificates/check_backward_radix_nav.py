"""Independent history scans, real compact openings and malformed archive controls."""

import argparse
from bisect import bisect_right
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from backward_radix_nav import FrozenNavigation, Navigation
from backward_radix_nav_bank import RowBank, write as write_bank
from backward_radix_nav_literal import Literal, write as write_literal
from backward_radix_nav_posts import Posting, Samples
from backward_radix_nav_wire import DiskPosting, ELIAS_FANO, IDENTITY, PACKED, Source, encode, plan
from backward_radix_rows import Writer, prove, read
from check_backward_radix_rows import scan


def postings(directory):
    rng = Random(9162)
    checks = 0
    observed = set()
    for cap, values, initial in [
        (16, list(range(1, 270)), 0),
        (1, [3 * i + 4 for i in range(600)], 2),
        (32, [17_000 * i + j + 31 for i in range(150) for j in range(32)] + [3_000_000], 8),
        (8, sorted(rng.sample(range(44, 80_000), 1088)), 1),
    ]:
        post = Posting(cap, 32, initial)
        truth = list(range(1, initial + 1))
        for v in values:
            truth.append(v)
            post.append(v)
        codec = plan(post, 4)
        observed.add(codec.mode)
        data = encode(post, codec, 4)
        path = directory / "standalone-block"
        path.write_bytes(bytes(40) + data)
        source = Source(path, "pread")
        try:
            disk = DiskPosting(source, 40, len(data) + 40, cap, 4, 32, None)
            indexed = Samples(32)
            for g in range(31, disk.full, 32):
                indexed.append(disk.maximum(g))
            for active in (None, indexed if indexed.size else None):
                disk.samples = active
                for i, v in enumerate(truth, 1):
                    assert post.select(i) == disk.select(i) == v
                    for target in (v - 1, v, v + 1):
                        assert post.rank(target) == disk.rank(target) == bisect_right(truth, target)
                        checks += 1
        finally:
            source.close()
    assert observed == {IDENTITY, PACKED, ELIAS_FANO}
    return checks


def row_sequence(stream, profile):
    writer = Writer(profile)
    bank, expected = [], []
    for i, slot in enumerate(stream, 1):
        row, ids = writer.append(slot, sha256(i.to_bytes(8, "big")).digest(), capture=True)
        bank.append(row)
        expected.append(ids)
    return bank, expected


def exact(directory):
    rng = Random(2018)
    work = dict(exhaustive_tables=0, old_tables=0, native_proofs=0, rejected=0)
    for stream in product(range(3), repeat=5):
        if any(x > max((0, *stream[:i])) + 1 for i, x in enumerate(stream)):
            continue
        bank, expected = row_sequence((0, *stream), 1)
        nav = Navigation(1, 3, 16)
        for row in bank:
            nav.append(row.slot)
            for old in bank[:row.seq]:
                assert nav.lookup(old) == expected[old.seq - 1] == scan(bank, old, 1)
                work["exhaustive_tables"] += 1
    for profile in (1, 2, 4):
        stream = ([0] * 125 + list(range(1, 68)) + [rng.randrange(68) for _ in range(560)] +
                  list(range(68, 160)) + [rng.choice([0, 2, 3, 15, 130]) for _ in range(200)])
        bank, expected = row_sequence(stream, profile)
        literal_path = directory / "literal"
        write_literal(literal_path, bank, profile, lambda row: expected[row.seq - 1])
        with Literal(literal_path, access="pread") as source:
            for row, truth in zip(bank, expected, strict=True):
                assert source.lookup(row) == truth
                work["old_tables"] += 1
        for absolute in (False, True):
            nav = Navigation(profile, 4, 16, absolute=absolute)
            for row in bank:
                nav.append(row.slot)
                if row.seq % 17 == 1:
                    prior = rng.randrange(row.seq)
                    assert nav.lookup(bank[prior]) == expected[prior] == scan(bank,bank[prior],profile)
                    work["old_tables"] += 1
            path = directory / "historical"
            wire = nav.write(path)
            assert wire["file_bytes"] == path.stat().st_size
            for indexed, access in ((False, "pread"), (True, "mmap")):
                with FrozenNavigation.open(path, indexed=indexed, access=access) as frozen:
                    for row, truth in zip(bank, expected, strict=True):
                        assert nav.lookup(row) == frozen.lookup(row) == truth
                        assert nav.slot_at(row.seq) == frozen.slot_at(row.seq) == row.slot
                        assert nav.slots_at(row.seq) == frozen.slots_at(row.seq) == row.slots
                        work["old_tables"] += 1
                    for _ in range(75):
                        i = rng.randrange(len(bank))
                        target = rng.randrange(bank[i].slots + 3)
                        actual = prove(bank, i + 1, target, profile, frozen.lookup)
                        control = prove(bank, i + 1, target, profile, lambda r: expected[r.seq - 1])
                        assert actual == control
                        direct = next((r.body for r in reversed(bank[:i + 1]) if r.slot == target), None)
                        assert read(i + 1, bank[i].root, target, profile, actual) == direct
                        work["native_proofs"] += 1
            data = path.read_bytes()
            for bad in (data[:-1], b"BADMAGIC" + data[8:], data[:16]):
                invalid = directory / "invalid"
                invalid.write_bytes(bad)
                try:
                    with FrozenNavigation.open(invalid):
                        pass
                except ValueError:
                    work["rejected"] += 1
                else:
                    raise AssertionError("invalid archive admitted")
    for slots in ([1], [0, 2]):
        nav = Navigation()
        try:
            for slot in slots:
                nav.append(slot)
        except ValueError:
            work["rejected"] += 1
        else:
            raise AssertionError("unlicensed dense slot birth")
    # A physical helper can be resumed without the original scalar tape or
    # any explicit row table. Exercise the high-domain fallback as well.
    stream = [0] * 20 + list(range(1,1026)) + [rng.randrange(1026) for _ in range(150)]
    bank, truths = row_sequence(stream,1)
    grow = Navigation(1,4,16)
    for row in bank[:1100]:
        grow.append(row.slot)
    resumed_path = directory / "resume"
    report = grow.write(resumed_path)
    assert report["codec"] == "routed"
    restored = Navigation.resume(resumed_path, indexed=False)
    for row in bank[1100:]:
        restored.append(row.slot)
    for i in [0,1,20,513,1024,1099,1100,len(bank)-1]:
        assert restored.slot_at(i+1) == bank[i].slot
        assert restored.lookup(bank[i]) == truths[i]
        work["old_tables"] += 1
    physical = directory / "digests"
    write_bank(physical,bank)
    changed = [replace(bank[0],body=bytes(32)),*bank[1:]]
    with RowBank(physical,restored,access="pread") as previous:
        write_bank(physical,changed)
        with RowBank(physical,restored) as current:
            assert previous[0].body == bank[0].body and current[0].body == bytes(32)
    boundary = Navigation(word_bits=8)
    for _ in range(255):
        boundary.append(0)
    try:
        boundary.append(0)
    except ValueError:
        work["rejected"] += 1
    else:
        raise AssertionError("word address wrapped")
    with TemporaryDirectory() as empty:
        for arc in (Navigation(), boundary):
            f = Path(empty) / "one"
            arc.write(f)
            with FrozenNavigation.open(f, indexed=False) as view:
                assert view.count == arc.count
                if arc.count:
                    assert view.lookup(SimpleNamespace(seq=100, slots=1, slot=0)) == [[0, 0]]
    return work


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        results = dict(posting_comparisons=postings(directory), **exact(directory))
    data = json.dumps(results, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(data)
    print(data, end="")


if __name__ == "__main__":
    main()
