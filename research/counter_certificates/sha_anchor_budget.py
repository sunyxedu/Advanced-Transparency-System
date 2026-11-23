"""Exact global midpoint budget for literal SHA-256 block openings under authenticated record endpoints."""

from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True)
class Record:
    raw_bytes: int
    prove_length: bool
    length_on_access: bool = False

    def __post_init__(self):
        require(type(self.raw_bytes) is int and 0 < self.raw_bytes < (1 << 61) - 1
                and type(self.prove_length) is bool and type(self.length_on_access) is bool
                and not (self.prove_length and self.length_on_access), "invalid nonempty RFC leaf length or policy")

    @property
    def data_blocks(self):
        return (self.raw_bytes + 64) // 64

    @property
    def blocks(self):
        return (self.raw_bytes + 1 + 9 + 63) // 64

    @property
    def effective(self):
        return self.blocks - int(self.prove_length or self.length_on_access)

    @property
    def pure_tail(self):
        return not (self.prove_length or self.length_on_access) and self.blocks > self.data_blocks


def effective_gaps(record, anchors):
    limit = record.effective
    require(all(type(x) is int and 0 < x < record.blocks for x in anchors)
            and all(a < b for a, b in zip(anchors, anchors[1:])), "untyped or unsorted state locations")
    cuts = [0, *(x for x in anchors if x < limit), limit]
    sizes = [b - a for a, b in zip(cuts, cuts[1:])]
    if record.pure_tail and anchors and anchors[-1] == limit - 1:
        sizes.pop()
    return sizes


def worst(records, anchors, q):
    gains = []
    for rec, cuts in zip(records, anchors, strict=True):
        gaps = sorted(effective_gaps(rec, cuts), reverse=True)
        if rec.length_on_access:
            gaps[0] += 1
        gains.extend(gaps)
    return sum(r.prove_length for r in records) + sum(sorted(gains, reverse=True)[:q])


def _threshold(records, z, budget):
    parts = [1] * len(records)
    residuals = []
    closures = []
    price = 0
    for i, record in enumerate(records):
        size = record.effective
        cost = max(0, size - z)
        full, rest = divmod(cost, z)
        active = record.length_on_access and size > z - 1
        if active:
            price += 1
            balanced = 1 + full + int(bool(rest))
            if size <= balanced * (z - 1):
                require(rest > 0, "unpriced activation threshold")
                rest += 1
            elif z > 1:
                extra = (size + z - 2) // (z - 1) - balanced
                closures.append((extra, i))
        used = min(full, budget)
        parts[i] += used
        budget -= used
        price += cost - used * z
        if full == used and rest:
            residuals.append((rest, i))
    for profit, i in sorted(residuals, reverse=True):
        if not budget:
            break
        parts[i] += 1
        price -= profit
        budget -= 1
    for extra, i in sorted(closures):
        if extra > budget:
            break
        parts[i] += extra
        budget -= extra
        price -= 1
    return price, parts


def _balanced(length, count):
    small, large_count = divmod(length, count)
    chunks = [small] * (count - large_count) + [small + 1] * large_count
    cuts, at = [], 0
    for chunk in chunks[:-1]:
        at += chunk
        cuts.append(at)
    return cuts


def optimize(records, budget, q):
    """Minimize worst verified compression steps for up to q distinct positive-length raw block lookups."""
    require(type(budget) is int and budget >= 0 and type(q) is int and q >= 0, "negative native resource limit")
    lengths = [r.effective for r in records]
    base = sum(r.prove_length for r in records)
    initial, spent = [], 0
    for rec in records:
        use = rec.pure_tail and spent < budget
        initial.append([rec.blocks - 1] if use else [])
        spent += use
    minimum = sum(lengths) + sum(r.length_on_access for r in records) - spent
    best_parts = None
    thresholds = set()
    for n, rec in zip(lengths, records, strict=True):
        if rec.length_on_access:
            thresholds.add(1)
        limit = min(n, budget + 1)
        for numerator, offset in [(n, 0), (n - 1, 1)]:
            k = 1
            while k <= limit:
                quotient = numerator // k
                thresholds.add(quotient + offset)
                if offset and rec.length_on_access:
                    thresholds.add(quotient + 2)
                k = numerator // quotient + 1 if quotient else limit + 1
    for z in sorted(thresholds):
        remaining, parts = _threshold(records, z, budget)
        if q * z + remaining < minimum:
            minimum, best_parts = q * z + remaining, parts
    best = initial if best_parts is None else [_balanced(n, k) for n, k in zip(lengths, best_parts, strict=True)]
    require(worst(records, best, q) == base + minimum, "unattained SHA anchor threshold")
    return base + minimum, best
