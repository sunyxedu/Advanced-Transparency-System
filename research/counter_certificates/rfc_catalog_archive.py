"""Serve pinned RFC checkpoints from independently certified runs and weighted anchors."""

from bisect import bisect_left
from dataclasses import dataclass
from itertools import chain

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_argument import Catalog, MAX_RECORDS, Statement, digest32, projected_keys
from rfc_catalog_query import (Opening, Query, consistency_path, open_catalog, verify_consistency,
                               verify_opening)


@dataclass(frozen=True)
class CertifiedRun:
    catalog: Catalog
    proof: bytes


@dataclass(frozen=True)
class KeyEvidence:
    statement: Statement
    proof: bytes
    opening: Opening


@dataclass(frozen=True)
class Part:
    raw_root: bytes
    evidence: KeyEvidence | None
    binary_peaks: tuple = ()


@dataclass(frozen=True)
class Answer:
    end: int
    single_catalog: bool
    parts: tuple
    consistency: tuple
    radix_bits: int = 1


def layout(end, single, radix_bits=1):
    require(type(end) is int and end >= 0 and type(single) is bool, 'prefix layout')
    require(type(radix_bits) is int and 1 <= radix_bits <= 16, 'radix width')
    if single:
        return [(0, end)] if end else []
    start, runs = 0, []
    remaining = end
    while remaining:
        top = remaining.bit_length()-1
        shift = top - top % radix_bits
        width = (remaining >> shift) << shift
        runs.append((start, width))
        start += width
        remaining -= width
    return runs


def new_run_size(end, radix_bits):
    """Only the least significant nonzero digit changes at the current endpoint."""
    trailing = (end & -end).bit_length()-1
    shift = trailing - trailing % radix_bits
    return ((end >> shift) & ((1 << radix_bits)-1)) << shift


def fold(peaks):
    root = None
    for peak in reversed(peaks):
        root = peak if root is None else TreeHash.join(peak, root)
    return TreeHash.empty if root is None else root


def local_query(q, start, size):
    lo, hi = max(q.start, start), min(q.stop, start+size)
    if lo < hi:
        return Query(q.key, lo-start, hi-start, q.latest)
    return None


def verify_answer(vm, pinned_size, pinned_root, query, answer):
    """The caller authenticates the original (size, root), e.g. a signed CT head."""
    require(type(pinned_size) is int and type(answer) is Answer and type(answer.end) is int
            and 0 <= pinned_size <= answer.end <= MAX_RECORDS, 'checkpoint coverage')
    require(type(query) is Query and type(answer.single_catalog) is bool, 'query mode')
    query.validate(pinned_size)
    spans = layout(answer.end, answer.single_catalog, answer.radix_bits)
    require(type(answer.parts) is tuple and len(answer.parts) == len(spans)
            and all(type(p) is Part and digest32(p.raw_root) for p in answer.parts),
            'certified run layout')
    all_peaks = []
    for part, (_, width) in zip(answer.parts, spans):
        count = 0 if answer.single_catalog or width.bit_count() == 1 else width.bit_count()
        require(type(part.binary_peaks) is tuple and len(part.binary_peaks) == count
                and all(map(digest32, part.binary_peaks)), 'raw run frontier encoding')
        if count:
            require(fold(part.binary_peaks) == part.raw_root, 'raw run frontier root')
            all_peaks.extend(part.binary_peaks)
        else:
            all_peaks.append(part.raw_root)
    verify_consistency(pinned_size, answer.end, pinned_root, fold(all_peaks),
                       answer.consistency)

    result = []
    order = reversed(range(len(spans))) if query.latest else range(len(spans))
    for i in order:
        start, width = spans[i]
        part = answer.parts[i]
        q = local_query(query, start, width)
        if q is None or (query.latest and result):
            require(part.evidence is None, 'unexpected catalog proof')
            continue
        ev = part.evidence
        require(type(ev) is KeyEvidence and type(ev.statement) is Statement
                and ev.statement.size == width and ev.statement.raw_root == part.raw_root,
                'catalog does not cover this raw run')
        vm.verify(ev.statement, ev.proof)
        result.extend((start+pos, raw) for pos, raw in verify_opening(ev.statement, q, ev.opening))
    return tuple(result)


class Archive:
    """Single-writer in-memory prover for the bounded guest. Prefix pins belong to the caller."""

    def __init__(self, vm, *, radix_bits=1):
        require(type(radix_bits) is int and 1 <= radix_bits <= 16, 'radix width')
        self.vm = vm
        self.radix_bits = radix_bits
        self.raw = Directory(TreeHash, True)
        self.records = []
        self.peaks = []
        self.sealed = []
        self.mass = 0

    def _prove(self, records):
        catalog = Catalog(records)
        return CertifiedRun(catalog, self.vm.prove(catalog))

    def append(self, record):
        old = len(self.records)
        require(old < MAX_RECORDS, 'archive exceeds guest profile')
        keys = projected_keys(record)
        size = old+1
        mass = self.mass + 1 + len(record) + len(keys)
        # Stage all fallible proof generation before advancing the visible archive.
        anchor = None
        if old and self.mass.bit_length() != mass.bit_length():
            anchor = self.peaks[0] if len(self.peaks) == 1 else self._prove(self.records)
        width = new_run_size(size, self.radix_bits)
        # Slice only the new run; scanning earlier records on every append would be quadratic.
        tail = self._prove(chain(self.records[size-width:], (record,)))
        prefix = len(self.peaks)
        covered = 1
        while covered < width:
            prefix -= 1
            covered += self.peaks[prefix].catalog.statement.size
        if anchor is not None:
            self.sealed.append((old, anchor))
        self.peaks[prefix:] = [tail]
        self.records.append(record)
        self.raw.append_leaf(TreeHash.leaf(record))
        self.mass = mass

    def pin(self, size):
        require(type(size) is int and 0 <= size <= len(self.records), 'unavailable original cut')
        return self.raw.at(size).root

    def answer(self, size, query):
        require(type(size) is int and 0 <= size <= len(self.records), 'unavailable original cut')
        query.validate(size)
        if not size:
            return Answer(0, False, (), ())
        i = bisect_left(self.sealed, size, key=lambda entry: entry[0])
        single = i < len(self.sealed)
        if single:
            end, anchor = self.sealed[i]
            runs = (anchor,)
        else:
            end, runs = len(self.records), self.peaks
        spans = layout(end, single, self.radix_bits)
        cut = self.raw.at(end)
        parts = []
        for run, (start, width) in zip(runs, spans):
            binary = ()
            if not single and width.bit_count() > 1:
                binary = tuple(cut.subroot(start+off, n) for off, n in layout(width, False))
            parts.append(Part(run.catalog.statement.raw_root, None, binary))
        order = reversed(range(len(runs))) if query.latest else range(len(runs))
        for j in order:
            q = local_query(query, *spans[j])
            if q is None:
                continue
            run = runs[j]
            opened = open_catalog(run.catalog, q)
            evidence = KeyEvidence(run.catalog.statement, run.proof, opened)
            parts[j] = Part(run.catalog.statement.raw_root, evidence, parts[j].binary_peaks)
            if query.latest and opened.records:
                break
        path = consistency_path(cut, size)
        return Answer(end, single, tuple(parts), path, self.radix_bits)
