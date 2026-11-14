"""Fixed sparse R1CS for delayed tuple products over a binary field.

This checks explicit assignments. It implements neither a raw-byte compiler
nor commitments, low-degree testing, Fiat--Shamir, or a succinct argument.
"""

from dataclasses import dataclass

from .counted_history import require


@dataclass(frozen=True)
class Obligation:
    width: int
    left: tuple
    right: tuple


@dataclass(frozen=True)
class Constraint:
    left: tuple
    right: tuple
    output: tuple


def _element(field, x):
    return type(x) is int and 0 <= x < field.size


def _form(field, form, wires):
    require(type(form) is tuple and all(type(t) is tuple and len(t) == 2
            and type(t[0]) is int and 0 <= t[0] < wires and _element(field, t[1])
            for t in form), 'linear form')
    values = {}
    for index, coefficient in form:
        values[index] = values.get(index, 0) ^ coefficient
    return tuple((i, c) for i, c in sorted(values.items()) if c)


def _next_power(value):
    return 1 << max(0, (value - 1).bit_length())


def fingerprint(field, rows, alpha, gamma):
    require(type(alpha) is tuple and alpha and all(_element(field, x) for x in alpha)
            and _element(field, gamma), 'challenge')
    require(type(rows) is tuple and all(type(row) is tuple and len(row) == len(alpha)
            and all(_element(field, x) for x in row) for row in rows), 'fingerprint rows')
    product = 1
    for row in rows:
        factor = gamma
        for x, a in zip(row, alpha):
            factor ^= field.mul(x, a)
        product = field.mul(product, factor)
    return product


class ProductCircuit:
    def __init__(self, field, early_size, obligations, deterministic=()):
        require(type(early_size) is int and early_size >= 1, 'early wire count')
        require(type(obligations) is tuple and all(isinstance(o, Obligation) for o in obligations),
                'obligations')
        for obligation in obligations:
            require(type(obligation.width) is int and obligation.width >= 1
                    and type(obligation.left) is tuple and type(obligation.right) is tuple
                    and len(obligation.left) == len(obligation.right), 'tuple cardinality')
            require(all(type(row) is tuple and len(row) == obligation.width
                        and all(type(i) is int and 0 <= i < early_size for i in row)
                        for row in obligation.left + obligation.right), 'early tuple references')
        require(type(deterministic) is tuple and all(isinstance(c, Constraint) for c in deterministic),
                'deterministic constraints')
        original = tuple(Constraint(*(_form(field, f, early_size)
                           for f in (c.left, c.right, c.output))) for c in deterministic)
        self.field, self.early_size, self.obligations = field, early_size, obligations
        challenge_count = sum(o.width + 1 for o in obligations)
        self.public_late = _next_power(challenge_count) if challenge_count else 0
        self.auxiliary_count = sum(2 * len(o.left) * (o.width + 1) for o in obligations)
        row_count = len(original) + self.auxiliary_count + len(obligations)
        self.half = _next_power(max(early_size, self.public_late + self.auxiliary_count,
                                    (row_count + 1) // 2))
        self.size = 2 * self.half
        self.challenge_slots, self.products = [], []
        cursor = self.half
        for obligation in obligations:
            self.challenge_slots.append((tuple(range(cursor, cursor + obligation.width)),
                                         cursor + obligation.width))
            cursor += obligation.width + 1
        cursor = self.half + self.public_late
        constraints = list(original)
        one = ((0, 1),)
        for obligation, (alpha, gamma) in zip(obligations, self.challenge_slots):
            sides, ends = [], []
            for rows in (obligation.left, obligation.right):
                previous, side = 0, []
                for row in rows:
                    terms = tuple(range(cursor, cursor + obligation.width))
                    cursor += obligation.width
                    for a, source, target in zip(alpha, row, terms):
                        constraints.append(Constraint(((a, 1),), ((source, 1),), ((target, 1),)))
                    after = cursor; cursor += 1
                    factor = ((gamma, 1),) + tuple((t, 1) for t in terms)
                    constraints.append(Constraint(factor, ((previous, 1),), ((after, 1),)))
                    side.append((row, terms, previous, after))
                    previous = after
                sides.append(tuple(side))
                ends.append(previous)
            constraints.append(Constraint(_form(field, tuple((end, 1) for end in ends), self.size),
                                          one, ()))
            self.products.append(tuple(sides))
        require(cursor == self.half + self.public_late + self.auxiliary_count
                and len(constraints) == row_count, 'circuit layout')
        self.constraints = tuple(constraints)
        self.challenge_slots, self.products = tuple(self.challenge_slots), tuple(self.products)
        self.matrices = tuple(tuple((row, wire, coefficient)
                              for row, c in enumerate(self.constraints)
                              for wire, coefficient in (c.left, c.right, c.output)[j])
                              for j in range(3))

    def public_inputs(self, challenges, early_public=()):
        require(type(challenges) is tuple and len(challenges) == len(self.obligations),
                'challenge count')
        require(type(early_public) is tuple and all(type(p) is tuple and len(p) == 2
                and type(p[0]) is int and 0 <= p[0] < self.early_size
                and _element(self.field, p[1]) for p in early_public), 'early public input')
        positions = [p[0] for p in early_public]
        require(positions == sorted(set(positions)) and all(i != 0 or x == 1 for i, x in early_public),
                'early public positions or one')
        public = {0: 1, **dict(early_public)}
        public.update((self.half + i, 0) for i in range(self.public_late))
        for challenge, obligation, (alpha, gamma) in zip(challenges, self.obligations, self.challenge_slots):
            require(type(challenge) is tuple and len(challenge) == 2
                    and type(challenge[0]) is tuple and len(challenge[0]) == obligation.width
                    and all(_element(self.field, a) for a in challenge[0])
                    and _element(self.field, challenge[1]), 'challenge values')
            public.update(zip(alpha, challenge[0]))
            public[gamma] = challenge[1]
        return public

    def witness(self, early, challenges, early_public=()):
        public = self.public_inputs(challenges, early_public)
        require(type(early) is tuple and len(early) == self.early_size
                and all(_element(self.field, a) for a in early), 'early assignment')
        require(all(early[i] == x for i, x in public.items() if i < self.half), 'early public mismatch')
        values = list(early) + [0] * (self.size - len(early))
        for i, x in public.items():
            values[i] = x
        for (alpha, gamma), sides in zip(self.challenge_slots, self.products):
            for side in sides:
                for row, terms, previous, after in side:
                    factor = values[gamma]
                    for a, source, target in zip(alpha, row, terms):
                        values[target] = self.field.mul(values[a], values[source])
                        factor ^= values[target]
                    values[after] = self.field.mul(values[previous], factor)
        return tuple(values)

    def accepts(self, values, challenges, early_public=()):
        public = self.public_inputs(challenges, early_public)
        if (type(values) is not tuple or len(values) != self.size
                or any(not _element(self.field, x) for x in values)
                or any(values[i] != x for i, x in public.items())):
            return False

        def evaluate(form):
            out = 0
            for wire, coefficient in form:
                out ^= self.field.mul(values[wire], coefficient)
            return out

        return all(self.field.mul(evaluate(c.left), evaluate(c.right)) == evaluate(c.output)
                   for c in self.constraints)
