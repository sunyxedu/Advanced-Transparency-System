"""Fixed-base powers and per-leaf quotients for products on a public binary time tree."""

from packed_digit_runs import require


class TimePathProducts:
    def __init__(self, group, cuts):
        require(type(cuts) is int and cuts > 0, "expected at least one time cut")
        self.group = group
        self.cuts = cuts
        self.width = 1 << (cuts - 1).bit_length()
        self.exponent_bits = 0

    def power(self, base, exponent):
        require(type(exponent) is int and exponent >= 0, "invalid public exponent")
        if exponent < 2:
            return base if exponent else 1
        self.exponent_bits += exponent.bit_length()
        return pow(base, exponent, self.group.modulus)

    def _validate(self, factors):
        require(len(factors) == 2 * self.width and all(type(x) is int and x >= 1 for x in factors),
                "expected one positive integer product per time node")

    def roots(self, factors):
        """At each cut return g raised to the product of its active node factors."""
        self._validate(factors)
        result = [None] * self.cuts
        stack = [(1, self.group.base)]
        while stack:
            node, previous = stack.pop()
            value = self.power(previous, factors[node])
            if node >= self.width:
                index = node - self.width
                if index < self.cuts:
                    result[index] = self.group.normalize(value)
            else:
                stack.extend(((2 * node + 1, value), (2 * node, value)))
        return result

    def challenge_tree(self, challenges):
        """An inactive cut has modulus 1. Active moduli may coincide or share factors."""
        require(len(challenges) == self.cuts and all(type(x) is int and x > 0 for x in challenges),
                "invalid leaf quotient moduli")
        tree = [1] * (2 * self.width)
        tree[self.width:self.width + self.cuts] = challenges
        for node in range(self.width - 1, 0, -1):
            tree[node] = tree[2 * node] * tree[2 * node + 1]
        return tree

    def quotients(self, factors, moduli):
        """For each active leaf modulus m return (g^floor(P/m), P mod m)."""
        self._validate(factors)
        require(len(moduli) == 2 * self.width and all(type(x) is int and x > 0 for x in moduli)
                and all(x == 1 for x in moduli[self.width + self.cuts:])
                and all(moduli[i] == moduli[2*i] * moduli[2*i+1] for i in range(1, self.width)),
                "incorrect quotient modulus tree")
        result = [None] * self.cuts
        stack = [(1, moduli[1], 1, 1)]
        n, base = self.group.modulus, self.group.base
        while stack:
            node, parent, quotient, residue = stack.pop()
            modulus = moduli[node]
            if modulus == 1:
                continue
            if parent != modulus:
                carry, residue = divmod(residue, modulus)
                quotient = self.power(quotient, parent // modulus) * self.power(base, carry) % n
            factor = factors[node]
            if factor != 1:
                carry, residue = divmod(residue * factor, modulus)
                quotient = self.power(quotient, factor) * self.power(base, carry) % n
            if node >= self.width:
                result[node - self.width] = self.group.normalize(quotient), residue
            else:
                stack.extend(((2 * node + 1, modulus, quotient, residue),
                              (2 * node, modulus, quotient, residue)))
        return result
