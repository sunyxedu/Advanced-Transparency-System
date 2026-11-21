"""Immediate original-prefix certificates with a reader budget and variable verification work."""

from bisect import bisect_left
from struct import pack

import external_prefix_caps as caps
from external_prefix_work import WorkAtoms
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
from vindex_history import uint


class Archive(caps.Archive):
    def __init__(self, context, initial, fine_evidence, *, group_limit=64, cache_ratio=1, restore=None,
                 atom_codec=WorkAtoms, oracle=caps.coins):
        super().__init__(context, initial, oracle=oracle, cache_ratio=cache_ratio, restore=restore,
                         witness_bound=True, atom_codec=atom_codec)
        require(callable(fine_evidence) and uint(group_limit) and group_limit > 0, "invalid group profile")
        self.group_limit = group_limit
        self.context = caps.hashed(b"CAPMASS1", self.context, pack(">Q", group_limit))
        self.fine_evidence = fine_evidence
        self.prefix_mass = [0]
        self.nodes = {}

    def _new_nodes(self, atom):
        mass = self.atom_codec.word_mass(atom.word)
        current = caps.weighted_leaf(self.context, atom.span, atom.word.root, mass)
        width = 1
        new = {(atom.span.lo, width): current}
        while atom.span.hi % (2*width) == 0:
            left = current[0].lo-width
            current = caps.weighted_join(self.nodes[left,width], current)
            width *= 2
            new[left,width] = current
        return mass, new

    def _range(self, lo, hi, new_nodes):
        frontier = []
        for width in aligned_widths(lo, hi):
            key = lo, width
            frontier.append(new_nodes[key] if key in new_nodes else self.nodes[key])
            lo += width
        return caps.weighted_frontier(frontier)

    def _group(self, part, atoms):
        span, mass, early = part
        seed = caps.lower_seed(self.context, span, early, mass, self.oracle)
        rows, parts = [], []
        for atom in atoms:
            opening = self.atom_codec.open(atom.word, atom.span, seed)
            rows.append([atom.span.wire(), atom.word.root, opening])
            parts.append(caps.weighted_leaf(self.context, atom.span, atom.word.root, self.atom_codec.open_mass(opening)))
        require(caps.weighted_group(parts) == part, "replayed block differs from the committed range")
        boundary = self.fine_evidence(span, [p[0] for p in parts])
        public = caps.middle_instance(self.context, span, early, seed, mass)
        word = caps.FullWord.make(b"M", public, caps.encode([rows,boundary]), bound=True)
        return caps.Group(caps.Header(span, early, word.root, mass), word)

    def tail_group(self, after, witness):
        atom = self._next_atom(after, witness)
        _, nodes = self._new_nodes(atom)
        return self._group(self._range(atom.span.lo, atom.span.hi, nodes), (atom,))

    def append(self, after, witness, *, start=None):
        atom = self._next_atom(after, witness)
        mass, new_nodes = self._new_nodes(atom)
        end = atom.span.hi
        total = self.prefix_mass[-1]+mass
        require(uint(total), "private work horizon exceeded")
        if start is None:
            cut = len(self.groups)
            merged = mass
            while cut:
                right = self.groups[cut-1].header
                if cut < self.group_limit and right.mass.bit_length() > merged.bit_length():
                    break
                merged += right.mass
                cut -= 1
            start = self.groups[cut].header.span.lo if cut < len(self.groups) else self.count
        else:
            require(uint(start) and start <= self.count, "invalid planned group start")
            cut = bisect_left(self.groups, start, key=lambda g: g.header.span.lo)
            require(cut < self.group_limit and (start == self.count or
                    (cut < len(self.groups) and self.groups[cut].header.span.lo == start)),
                    "planned interval splits a previous group or exceeds the reader budget")
        capacity = (total+self.cache_ratio-1)//self.cache_ratio
        keep = bisect_left(self.prefix_mass, total-capacity)
        part = self._range(start, end, new_nodes)
        group = self._group(part, self._source(start, min(keep,self.count), atom))
        self.groups[cut:] = [group]
        self.nodes.update(new_nodes)
        self.prefix_mass.append(total)
        for i in range(self.first_cached, min(keep,self.count)):
            del self.cached[i]
        if self.count >= keep:
            self.cached[self.count] = atom
        self.count, self.tip, self.first_cached = end, after, keep
        return group
