"""Price positive and negative native historical queries over a legal product distribution of literals."""

from fractions import Fraction

from ct_semantic_index import varint
from latest_native_window_sweep import latest_rates
from native_point_cache_gain import native_graph
from packed_digit_runs import require
from vindex_external_audit import valid_name
from window_profile_sweep_full import compile_full_rates
from window_profile_sweep_posting import posting_costs, sweep_posting_rates


class LiteralBitProduct:
    """A fixed number of printable bytes with independent, exact, MSB-first bit probabilities."""

    def __init__(self, per_byte):
        self.bits = []
        self.tables = []
        known = {}
        for row in per_byte:
            ps = tuple(row)
            require(len(ps) == 8 and all(isinstance(p, (int, Fraction)) and 0 <= p <= 1 for p in ps),
                    "provide eight exact bit probabilities per literal byte")
            low = sum((p == 1) << (7 - j) for j, p in enumerate(ps))
            high = sum((p != 0) << (7 - j) for j, p in enumerate(ps))
            require(33 <= low <= high <= 126, "the literal law emits a noncanonical byte")
            self.bits.extend(ps)
            if ps not in known:
                table = {0: 1}
                for p in ps:
                    child = {}
                    for prefix, weight in table.items():
                        if p < 1:
                            child[2 * prefix] = weight * (1 - p)
                        if p > 0:
                            child[2 * prefix + 1] = weight * p
                    table = child
                known[ps] = table
            self.tables.append(known[ps])
        require(1 <= len(self.tables) <= 1024, "invalid fixed literal length")

    @classmethod
    def from_masks(cls, exemplar, free_masks, *, probability=Fraction(1, 2)):
        require(valid_name(exemplar) and type(free_masks) is bytes and len(exemplar) == len(free_masks),
                "a literal and one free-bit mask per byte are required")
        return cls([[probability if mask & (1 << bit) else (value >> bit) & 1
                     for bit in reversed(range(8))] for value, mask in zip(exemplar, free_masks, strict=True)])

    def probability_one(self, bit):
        require(0 <= bit < 8192, "native Patricia split outside the key domain")
        if bit < len(self.bits):
            return self.bits[bit]
        return int(bit >= len(self.bits) + 8)

    def probability(self, literal):
        if len(literal) != len(self.tables):
            return 0
        total = 1
        for table, byte in zip(self.tables, literal, strict=True):
            if byte not in table:
                return 0
            total *= table[byte]
        return total


def routes(children, roots, splits, names, counts, issue_rates, law, grain):
    """Return hidden Patricia operand rates and the reached terminal's original posting costs."""
    require(len(children) == len(splits) == len(names) == len(counts) and len(roots) == len(issue_rates),
            "inconsistent historical native route arrays")
    root_cost, _ = posting_costs(grain)
    live = [0] * len(children)
    entered = [0] * len(children)
    direct = [0] * len(children)
    empty = 0
    for root, weight in zip(roots, issue_rates, strict=True):
        require(-1 <= root < len(children) and weight >= 0, "invalid historical query root or mass")
        if root < 0:
            empty += weight
        else:
            live[root] += weight
            entered[root] += weight
    known = {}
    positive = negative = positive_post = negative_post = branches = guards = 0
    for i in reversed(range(len(children))):
        if children[i]:
            left, right = children[i]
            b = splits[i]
            require(0 <= left < i and 0 <= right < i and left != right and
                    all(not children[v] or b < splits[v] for v in (left, right)),
                    "invalid historical Patricia branch or nonincreasing split")
            for v in (left, right):
                live[v] += live[i]
            go_right = entered[i] * law.probability_one(b)
            go_left = entered[i] - go_right
            direct[left] += go_right
            direct[right] += go_left
            entered[left] += go_left
            entered[right] += go_right
            branches += entered[i] * (len(varint(b)) + 32)
        else:
            key = names[i]
            if key not in known:
                require(valid_name(key), "invalid registered native key")
                known[key] = law.probability(key)
            selected = live[i] * known[key]
            missed = entered[i] - selected
            require(missed >= 0 and counts[i] > 0, "native terminal cannot account for its exact-key mass")
            cost = root_cost(counts[i])
            positive += selected
            negative += missed
            positive_post += selected * cost
            negative_post += missed * cost
            guards += missed * (len(varint(len(key))) + len(key) + 1 + 32)
    require(empty + positive + negative == sum(issue_rates), "incomplete native literal routes")
    return dict(map_base=direct, key_weights=known, positive_mass=positive, negative_terminal_mass=negative,
                empty_map_mass=empty, positive_terminal_hashes=positive_post, negative_terminal_hashes=negative_post,
                map_proof_bytes=branches + guards)


def compile_literal_service(plan, native_map, posts, profiles, law, grain):
    """Price the original single-literal service for (issue, lo, hi, latest, unconditional rate)."""
    profiles = list(profiles)
    children, roots, _, ids = native_graph(native_map)
    require(len(roots) == len(plan.dates) + 1 and roots[0] < 0, "incompatible held raw and map calendars")
    blob = (native_map.source / "keys").read_bytes()
    keys = []
    for off in native_map.key_offsets:
        size = int.from_bytes(blob[off:off + 2], "big")
        key = blob[off + 2:off + 2 + size]
        require(len(key) == size and valid_name(key), "invalid historical key tape")
        keys.append(key)
    require(set(keys) == {k for k, seq in posts.items() if seq},
            "registered native key universe differs from the supplied source mapping")
    splits = [-1] * len(ids)
    names = [None] * len(ids)
    counts = [0] * len(ids)
    for i, physical in enumerate(ids):
        site = native_map.site_of[physical]
        if physical < native_map.branch_rows:
            splits[i] = native_map.splits[site]
        else:
            names[i] = keys[site - len(native_map.splits)]
            counts[i] = native_map.counts[physical - native_map.branch_rows]
    issue_rates = [0] * len(plan.dates)
    full, last = [], []
    for e, lo, hi, latest, weight in profiles:
        require(0 <= e < len(plan.dates) and 0 <= lo <= hi <= plan.dates[e] and weight >= 0,
                "invalid old literal window")
        issue_rates[e] += weight
        (last if latest else full).append((e, lo, hi, weight))
    result = routes(children, roots[1:], splits, names, counts, issue_rates, law, grain)
    positive = {k: w for k, w in result["key_weights"].items() if w}
    named = {k: posts[k] for k in positive}
    raw1, first = compile_full_rates(plan, named, full, key_weights=positive)
    raw2, second = latest_rates(plan, named, last, key_weights=positive)
    target, intervals = sweep_posting_rates(plan.dates, named, profiles, grain, key_weights=positive)
    outer = first["fixed_outer"] + second["fixed_outer"]
    require(target >= result["positive_terminal_hashes"], "missing exact-positive posting root hashes")
    requested = [a + b for a, b in zip(raw1, raw2, strict=True)]
    returned = [a + b for a, b in zip(first["returned"], second["returned"], strict=True)]
    result.update(raw_base=requested, returned=returned, raw_sibling_bytes=32 * (sum(requested) - sum(returned)),
                  nonempty_raw=first["nonempty"] + second["nonempty"], fixed_outer=outer,
                  positive_posting_hashes=target, posting_rank_intervals=intervals,
                  fixed_hashes=outer + target + result["negative_terminal_hashes"])
    return result
