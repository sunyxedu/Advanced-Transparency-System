"""Subdivide an original block into authenticated machine steps without changing its raw cover."""

from dataclasses import dataclass
from struct import pack

import external_prefix_caps as caps
from packed_digit_runs import require


def subcontext(context, macro):
    return caps.hashed(b"CAPSUBC1", context, pack(">Q",macro.lo), macro.before)


def root_of(context, macro, parts, bound):
    frontier = []
    previous = macro.before
    for i, (span, root) in enumerate(parts):
        require(span.lo == i and span.hi == i+1 and span.before == previous
                and type(root) is bytes and len(root) == (64 if bound else 32), "invalid private work boundary")
        previous = span.after
        item = span, caps.leaf_cap(context, span, root)
        while frontier and frontier[-1][0].hi-frontier[-1][0].lo == item[0].hi-item[0].lo:
            item = caps.merge_caps(frontier.pop(), item)
        frontier.append(item)
    require(frontier and previous == macro.after, "incomplete original block computation")
    witness = b""
    if bound:
        witness = caps.hashed(b"CAPSUBW1", context, macro.wire(),
                              caps.encode([[s.wire(),h[:32]] for s,h in frontier]))
    return witness+caps.hashed(b"CAPSUBR1", context, macro.wire(), caps.encode([[s.wire(),h] for s,h in frontier]))


@dataclass(frozen=True, slots=True)
class Pack:
    words: tuple
    root: bytes


class WorkAtoms:
    identifier = caps.hashed(b"CAPWORK1")

    @staticmethod
    def make(context, macro, data, bound):
        ctx = subcontext(context, macro)
        records = caps.decode(data)
        require(type(records) is list and records, "missing private machine steps")
        words = []
        for item in records:
            require(type(item) is list and len(item) == 2 and type(item[1]) is bytes, "invalid private step")
            span = caps.Span.parse(item[0])
            words.append((span, caps.FullAtoms.make(ctx, span, item[1], bound)))
        return Pack(tuple(words), root_of(ctx, macro, ((s,w.root) for s,w in words), bound))

    @staticmethod
    def open(word, _macro, seed):
        return [[s.wire(), w.root, caps.FullAtoms.open(w, s, seed)] for s,w in word.words]

    @staticmethod
    def open_mass(openings):
        require(type(openings) is list and openings, "missing private work")
        return len(openings)

    @staticmethod
    def word_mass(word):
        return len(word.words)

    @staticmethod
    def check(context, macro, root, seed, openings, check_step):
        ctx = subcontext(context, macro)
        require(type(openings) is list and openings, "missing sampled private machine steps")
        parts = []
        for item in openings:
            require(type(item) is list and len(item) == 3, "malformed private step response")
            parts.append((caps.Span.parse(item[0]), item[1]))
        require(root_of(ctx, macro, parts, len(root) == 64) == root, "wrong private computation commitment")
        for (span, cap), (_, _, opening) in zip(parts, openings, strict=True):
            body = caps.read_word(b"L", caps.leaf_instance(ctx, span), cap, caps.selection(seed, span.lo), opening)
            check_step(macro, span, len(parts), body)
