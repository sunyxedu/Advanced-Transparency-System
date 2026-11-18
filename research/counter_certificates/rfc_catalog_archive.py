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


@dataclass(frozen=True)
class Answer:
    end: int
    single_catalog: bool
    parts: tuple
    consistency: tuple


def layout(end, single):
    if single:
        return [(0, end)] if end else []
    start, runs = 0, []
    for height in reversed(range(end.bit_length())):
        width = 1 << height
        if end & width:
            runs.append((start, width))
            start += width
    return runs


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
    spans = layout(answer.end, answer.single_catalog)
    require(type(answer.parts) is tuple and len(answer.parts) == len(spans)
            and all(type(p) is Part and digest32(p.raw_root) for p in answer.parts),
            'certified run layout')
    root = None
    for part in reversed(answer.parts):
        root = part.raw_root if root is None else TreeHash.join(part.raw_root, root)
    verify_consistency(pinned_size, answer.end, pinned_root, root or TreeHash.empty,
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

    def __init__(self, vm):
        self.vm = vm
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
        width = size & -size
        # Slice only the new run; scanning earlier records on every append would be quadratic.
        tail = self._prove(chain(self.records[size-width:], (record,)))
        prefix = len(self.peaks) - (width.bit_length()-1)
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
        spans = layout(end, single)
        parts = [Part(run.catalog.statement.raw_root, None) for run in runs]
        order = reversed(range(len(runs))) if query.latest else range(len(runs))
        for j in order:
            q = local_query(query, *spans[j])
            if q is None:
                continue
            run = runs[j]
            opened = open_catalog(run.catalog, q)
            evidence = KeyEvidence(run.catalog.statement, run.proof, opened)
            parts[j] = Part(run.catalog.statement.raw_root, evidence)
            if query.latest and opened.records:
                break
        path = consistency_path(self.raw.at(end), size)
        return Answer(end, single, tuple(parts), path)
