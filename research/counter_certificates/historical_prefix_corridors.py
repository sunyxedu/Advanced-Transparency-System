"""Optimal historical digest allocation inside independently updating, already occupied key prefixes."""

from historical_hot_directory import Cache
from packed_digit_runs import require


def allocate(lengths, max_keys, budget):
    """Minimize retained chain checkpoints while the largest max_keys local work bounds sum to budget."""
    require(lengths and all(type(n) is int and n >= 0 for n in lengths), 'invalid corridor lengths')
    require(type(max_keys) is int and max_keys > 0 and type(budget) is int and budget >= 0,
            'invalid historical query budget')
    count = min(max_keys, len(lengths))
    if sum(sorted(lengths, reverse=True)[:count]) <= budget:
        return 0, tuple(lengths)
    best_price = sum(lengths) + 1
    best_limits = None
    # Sum of the k largest t_i is min_u(k*u + sum(max(t_i-u, 0))).
    for threshold in range(min(max(lengths), budget // count) + 1):
        available = budget - count * threshold
        prices = {0: 0}
        decisions = []
        for length in lengths:
            base = min(threshold, length)
            next_prices = {}
            predecessor = {}
            for used, price in prices.items():
                for extra in range(min(length - base, available - used) + 1):
                    total = used + extra
                    limit = base + extra
                    option = price + length // (limit + 1)
                    if total not in next_prices or option < next_prices[total]:
                        next_prices[total] = option
                        predecessor[total] = used, limit
            prices = next_prices
            decisions.append(predecessor)
        used = min(prices, key=prices.get)
        if prices[used] < best_price:
            best_price = prices[used]
            limits = []
            for layer in reversed(decisions):
                used, limit = layer[used]
                limits.append(limit)
            best_limits = tuple(reversed(limits))
    require(best_limits is not None and sum(sorted(best_limits, reverse=True)[:count]) <= budget,
            'infeasible native digest placement')
    return best_price, best_limits


class PrefixCorridors(Cache):
    """Serve the same native roots when each nonempty prefix has one old key changed at every release."""

    def __init__(self, full, start, end, budget, max_keys, prefix_bits):
        require(type(prefix_bits) is int and 0 <= prefix_bits <= 256, 'invalid prefix width')
        super().__init__(full, start, end, 0, max_keys)
        require(self.fixed_root is not None and all(v.birth <= start for v in self.vertices.values()),
                'prefix corridor uniform-update theorem requires the complete entering topology')
        self.budget = budget
        groups = []

        def collect(key):
            vertex = self.vertices[key]
            if key[0] < prefix_bits:
                for child in vertex.children:
                    collect(child)
                return
            require(vertex.hot == 1, 'each prefix must have exactly one modified key')
            path = []
            node = key
            while self.vertices[node].children:
                if node != key:
                    path.append(node)
                node, = (child for child in self.vertices[node].children if self.vertices[child].hot)
            versions = self.leaf[node]
            require(len(versions) == end - start + 1 and [time for time, _ in versions[1:]] == list(range(start + 1, end + 1)),
                    'exact allocation requires a fresh head in every corridor and epoch')
            groups.append(tuple(reversed(path)))

        collect(self.fixed_root)
        lengths = tuple(len(chain) for chain in groups)
        price, limits = allocate(lengths, max_keys, budget)
        billed = set()
        for chain, limit in zip(groups, limits, strict=True):
            for height, vertex in enumerate(chain, 1):
                if height % (limit + 1):
                    del self.stored[vertex]
                else:
                    billed.add(vertex)
        self.sampled_unary = (end - start) * len(billed)
        total = sum(len(versions) - 1 for versions in self.stored.values())
        top = total - self.sampled_unary
        require(self.sampled_unary == price * (end - start) and 0 <= top <= 2 * (len(groups) - 1) * (end - start),
                'wrong native historical prefix accounting')
        self.metrics = dict(hot_prefixes=len(groups), prefix_bits=prefix_bits, base_directory_digests=len(self.base),
                            chain_lengths=lengths, local_work_limits=limits, exact_corridor_words=self.sampled_unary,
                            additional_top_words=top, total_new_directory_words=total,
                            topology_intervals=sum(map(len, self.links.values())),
                            leaf_value_entries=sum(map(len, self.leaf.values())))
