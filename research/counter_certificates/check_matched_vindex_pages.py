"""Serve the held-out 9217 historical transactions from already-built native VIndex files."""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from struct import Struct
from tempfile import NamedTemporaryFile
from time import perf_counter, process_time
from unittest.mock import patch

from bench_vindex_dated_storage import Original
from check_version_page_service import AREA as PAGES, batches, load, verify_service
from check_vindex_dated_storage import AREA as DATED, MODES, reader
from ct_semantic_index import varint
from external_prefix_caps import encode
from native_history_exits import ExitReader, PlacedReader
from native_version_pages import HEADER
from native_version_pointer_control import PointerReader
from packed_digit_runs import require
from vindex_dated_storage import Source
from vindex_external_audit import EMPTY, ExternalAudit, NODE, U64, VALUE, bit, valid_name, verify_lookup
from vindex_transaction_io import TransactionIO, classify_archive


OUT = Path('tmp/matched-native-page-io-2026-11-24')
CASES = {'go': 'go262144', 'go49152': 'go49152', 'sabre': 'sabre8192', 'argon': 'argon24576'}
PAGED = {'old-edges': ExitReader, 'placed-hashes': PlacedReader, 'aligned-shelves': PlacedReader,
         'aligned-next-fit': PlacedReader,
         'by-native-id': PointerReader, 'cluster-clock-with-boundaries': PointerReader}
BASELINES = ('old-66', 'old-66-sliced', *MODES)
FIELDS = Struct('>HQQ')


def save_report(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode='w', dir=path.parent, prefix='.'+path.name+'.', delete=False) as out:
        temp = Path(out.name)
        try:
            json.dump(data, out, indent=2)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


class Points:
    def __init__(self, db, original=False):
        self.db = db
        self.original = original

    def batch(self, epoch, names):
        if self.original:
            entry = self.db.files['roots'].take((self.db.epochs - epoch) * U64.size, U64.size)
            i = U64.unpack(entry)[0]
            root = self.db.node(i)[-1] if i else EMPTY
        else:
            root = self.db.root(epoch)
        return root, [self.db.lookup(epoch, name) for name in names]


class SlicedOriginal:
    """The same 66-byte DAG, reading only the actual proof fields and sharing them inside a batch."""
    def __init__(self, db):
        require(2*U64.size + FIELDS.size + 32 == NODE.size, 'unexpected original native record format')
        self.db = db

    def batch(self, epoch, names):
        require(0 <= epoch <= self.db.epochs and all(map(valid_name, names)), 'invalid original batch')
        files = self.db.files
        root_id = U64.unpack(files['roots'].take((self.db.epochs-epoch)*U64.size, U64.size))[0]
        if not root_id:
            return EMPTY, [(None, b'', None) for _ in names]
        fields, digests, terminals = {}, {}, {}

        def structure(i):
            if i not in fields:
                fields[i] = FIELDS.unpack(files['nodes'].take((i-1)*NODE.size+2*U64.size, FIELDS.size))
            return fields[i]

        def digest(i):
            if i not in digests:
                digests[i] = files['nodes'].take(i*NODE.size-32, 32)
            return digests[i]

        answers = []
        for name in names:
            i, path, previous = root_id, [], -1
            while True:
                code, left, right = structure(i)
                if code == 0:
                    break
                b = code-1
                require(previous < b < 8192, 'invalid original branch order')
                i, sibling = (right, left) if bit(name, b) else (left, right)
                path.append(varint(b)+digest(sibling))
                previous = b
            if i not in terminals:
                size = int.from_bytes(files['keys'].take(left, 2), 'big')
                terminals[i] = files['keys'].take(left+2, size), VALUE.unpack(files['values'].take(right, VALUE.size))
            other, ticket = terminals[i]
            hit = other == name
            prefix = b'' if hit else varint(len(other))+other+b' '+ticket[-1]
            answers.append((ticket[-1] if hit else None, prefix+b''.join(reversed(path)), ticket if hit else None))
        return digest(root_id), answers


@contextmanager
def opened(mode, folder, loc, page_dir, *, io=None, mmap=False):
    """The selective readers keep their normally decoded, fixed file headers between transactions."""
    with ExitStack() as stack:
        if mode in PAGED:
            opts = {'physical_block': 4096} if mode in ('aligned-shelves', 'aligned-next-fit') else {}
            db = PAGED[mode](page_dir / mode, loc, **opts)
            stack.callback(db.close)
            sizes = {name: os.fstat(f.fileno()).st_size for name, f in db.f.items()}
            if io is not None:
                roles = {'pages': 'directory', 'roots': 'roots', 'keys': 'keys', 'values': 'value_metadata'}
                info = {name: io.file(f, roles[name]) for name, f in db.f.items()}
                # The ordinary file constructor read HEADER.size bytes directly via .read().
                # Reproduce that same range for a separately billed cold opener.
                io.take(info['roots'], 0, HEADER.size)
                db._take = lambda name, at, n: io.take(info[name], at, n)
            yield db, sizes
            return
        if io is not None:
            def source_take(source, at, n):
                return io.take(io.file(source.file), at, n)
            stack.enter_context(patch.object(Source, 'take', source_take))
        if mode in ('old-66', 'old-66-sliced'):
            db = Original(loc, mapped=mmap)
            stack.callback(db.close)
            sizes = {name: f.size for name, f in db.files.items()}
            if io is not None:
                roles = {'nodes': 'directory', 'roots': 'roots', 'keys': 'keys', 'values': 'value_metadata'}
                for name, f in db.files.items():
                    io.file(f.file).role = roles[name]
            yield (Points(db, original=True) if mode == 'old-66' else SlicedOriginal(db)), sizes
        else:
            db = reader(folder, loc, mode, leaf_hashes=True, meter=False, mapped=mmap)
            stack.callback(db.close)
            sizes = {Path(f.file.name).name: f.size for f in (db.map, db.meta, *db.store.values())}
            if io is not None:
                classify_archive(io, db)
            yield Points(db), sizes


def physical(mode, folder, location, page_dir, tests, gold):
    io = TransactionIO()
    total = Counter()
    portions = {'single': Counter(), 'multi': Counter()}
    with opened(mode, folder, location, page_dir, io=io) as (engine, disk):
        open_cost = dict(io.counts())
        start, cpu = perf_counter(), process_time()
        for (epoch, names), target in zip(tests, gold, strict=True):
            io.clear()
            require(engine.batch(epoch, names) == target, 'wrong native pin, point proof or posting ticket')
            counts = io.counts()
            counts['transactions'] += 1
            total.update(counts)
            portions['single' if len(names) == 1 else 'multi'].update(counts)
        seconds = dict(wall=perf_counter()-start, cpu=process_time()-cpu)
    return dict(heldout=dict(total), by_width=portions, opened=open_cost, files=disk, instrumented_seconds=seconds)


def unmetered(mode, folder, location, page_dir, tests, gold):
    with opened(mode, folder, location, page_dir, mmap=True) as (engine, _):
        start, cpu = perf_counter(), process_time()
        for (epoch, names), target in zip(tests, gold, strict=True):
            require(engine.batch(epoch, names) == target, 'wrong native response during uninstrumented timing')
        return dict(cpu=process_time()-cpu, wall=perf_counter()-start)


def validate_gold(tests, loc, pins):
    original = ExternalAudit(loc, existing=True)
    try:
        require([original.root(e)[1] for e in range(len(pins))] == pins, 'independent native root mismatch')
        out = []
        evidence = sha256()
        for e, names in tests:
            answers = [original.lookup(e, k) for k in names]
            for name, (value, proof, _) in zip(names, answers, strict=True):
                verify_lookup(pins[e], name, value, proof)
            evidence.update(encode([e, names, pins[e], answers]))
            out.append((pins[e], answers))
        return out, evidence.hexdigest()
    finally:
        original.close()


def run(case, repeats, core):
    if core is not None:
        os.sched_setaffinity(0, {core})
    folder = DATED / CASES[case]
    page_dir = PAGES / (case + '-4096-1024-256')
    reference = json.loads((page_dir / 'report.json').read_bytes())
    loc, dates, rows, raw, posts, signed_size, pins = load(case)
    tests = batches(dates, posts, 9217)
    keys = sum(len(names) for _, names in tests)
    require((len(tests), keys, len(dates), len(rows), signed_size) ==
            tuple(reference[k] for k in ('heldout_batches', 'heldout_keys', 'cuts', 'indexed', 'pinned_source_size')),
            'inconsistent source or held-out population')
    gold, proof_hash = validate_gold(tests, loc, pins)
    raw_dir = page_dir / 'original-source' if case == 'go' else loc.parent
    # Check complete original postings and output receipts in addition to every measured held-out point.
    original = ExternalAudit(loc, existing=True)
    try:
        with opened('direct', folder, loc, page_dir, mmap=True) as (engine, _):
            service = verify_service(case, engine, original, dates, pins, rows, raw, posts, raw_dir)
    finally:
        original.close()
    result = {}
    for mode in (*BASELINES, *PAGED):
        result[mode] = physical(mode, folder, loc, page_dir, tests, gold)
        if mode in PAGED:
            expected = reference['layouts'][mode]['heldout']['aligned_page_blocks']
            require(result[mode]['heldout']['blocks_directory'] == expected,
                    'read different directory blocks than independent native page experiment')
        sample = result[mode]['heldout']
        print(case, mode, sample['blocks_directory'], sample['transaction_blocks'], flush=True)
    order = list(result)
    rng = Random(9385)
    for _ in range(repeats):
        rng.shuffle(order)
        for mode in order:
            result[mode].setdefault('unmetered_seconds', []).append(
                unmetered(mode, folder, loc, page_dir, tests, gold))
    for arm in result.values():
        if arm.get('unmetered_seconds'):
            arm['unmetered_median'] = {k: median(s[k] for s in arm['unmetered_seconds']) for k in ('wall', 'cpu')}
    report = dict(case=case, calendar=dates, source_signed_size=signed_size, indexed=len(rows),
                  queries=keys, transactions=len(tests), block=4096, seed=9217,
                  query_sha256=sha256(encode(tests)).hexdigest(), response_sha256=proof_hash,
                  genuine_service=service, physical=result, shared_files=reference['shared_files'],
                  timing=dict(repetitions=repeats, core=core, unmetered_mmap=BASELINES, unmetered_native_pread=list(PAGED)),
                  scope='pread on the first application-cache miss in each aligned physical block per transaction. '
                        'Role-specific sets may overlap in a physical file. Total counts actual calls once. '
                        'Fixed archive format headers persist; opener billed separately. No OS-cache eviction. '
                        'Point proofs and original posting offsets checked on every transaction. '
                        'Raw provenance, signature, posting windows and stock output validation performed outside timing.')
    save_report(OUT / (case + '.json'), report)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case', choices=CASES)
    cli.add_argument('--core', type=int)
    cli.add_argument('--repeats', type=int, default=3)
    args = cli.parse_args()
    require(args.repeats >= 0, 'invalid timing repetition count')
    run(args.case, args.repeats, args.core)
