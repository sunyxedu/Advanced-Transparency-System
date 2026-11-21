"""Linear-word birth-filtered predecessor catalogs and rank lookup on ordered event coordinates."""

from bisect import bisect_right

from packed_digit_runs import require


class SampledRanks:
    def __init__(self, bits, coordinates=()):
        require(type(bits) is int and bits > 0, "invalid predecessor coordinate width")
        self.bits, self.values, self.prefixes = bits, [], {}
        for value in coordinates:
            self.append(value)

    def append(self, value):
        require(type(value) is int and 0 <= value < 1 << self.bits
                and (not self.values or self.values[-1] < value), "unordered predecessor coordinates")
        index = len(self.values)
        self.values.append(value)
        if index and index % self.bits == 0:
            for depth in range(self.bits + 1):
                label = depth, value >> (self.bits-depth)
                first, _ = self.prefixes.get(label, (index, index))
                self.prefixes[label] = first, index

    def floor(self, value):
        if not self.values or value < self.values[0]:
            return -1
        if value >= self.values[-1]:
            return len(self.values)-1
        start = 0
        if self.prefixes:
            lo, hi = 0, self.bits+1
            while lo+1 < hi:
                middle = (lo+hi)//2
                if (middle, value >> (self.bits-middle)) in self.prefixes:
                    lo = middle
                else:
                    hi = middle
            first, last = self.prefixes[lo, value >> (self.bits-lo)]
            if lo == self.bits or (value >> (self.bits-lo-1)) & 1:
                start = last
            else:
                start = max(0, first-self.bits)
        return bisect_right(self.values, value, start, min(len(self.values), start+self.bits))-1


class Catalog:
    def __init__(self, items, key_bits, time_bits):
        self.items = list(items)
        ordered = sorted(self.items)
        self.labels = SampledRanks(key_bits, (key for key, _ in ordered))
        self.weights = [0] + [t+1 for _, t in ordered]
        n = len(self.weights)
        self.parent = [0] * n
        stack = [0]
        for i in range(1, n):
            while self.weights[stack[-1]] >= self.weights[i]:
                stack.pop()
            self.parent[i] = stack[-1]
            stack.append(i)
        size, heavy = [1] * n, [None] * n
        for i in range(n-1, 0, -1):
            p = self.parent[i]
            size[p] += size[i]
            if heavy[p] is None or size[i] > size[heavy[p]]:
                heavy[p] = i
        self.owner, self.paths, self.ranks = [0]*n, [], []
        head_children = []
        for i in range(n):
            if i and heavy[self.parent[i]] == i:
                continue
            h = len(self.paths)
            head_children.append([])
            if i:
                head_children[self.owner[self.parent[i]]].append(h)
            path = []
            j = i
            while j is not None:
                self.owner[j] = h
                path.append(j)
                j = heavy[j]
            self.paths.append(path)
            self.ranks.append(SampledRanks(time_bits, (self.weights[j] for j in path)))

        self.walk, self.depth, self.first = [], [0]*len(self.paths), [0]*len(self.paths)

        def tour(h, depth):
            self.first[h], self.depth[h] = len(self.walk), depth
            self.walk.append(h)
            for c in head_children[h]:
                tour(c, depth+1)
                self.walk.append(h)

        tour(0, 0)
        self.block = n.bit_length()
        heights = max(self.depth)+1
        prior = [None]*heights
        self.before, self.masks = [], []
        for lo in range(0, len(self.walk), self.block):
            self.before.append(prior.copy())
            masks = [0]*heights
            for j, h in enumerate(self.walk[lo:lo+self.block]):
                depth = self.depth[h]
                masks[depth] |= 1 << j
                prior[depth] = h
            self.masks.append(masks)

    def _head(self, head, depth):
        block, within = divmod(self.first[head], self.block)
        seen = self.masks[block][depth] & ((1 << (within+1))-1)
        if seen:
            return self.walk[block*self.block + seen.bit_length()-1]
        return self.before[block][depth]

    def find(self, key, time):
        i = self.labels.floor(key)+1
        target = time+1
        if i and self.weights[i] > target:
            head = self.owner[i]
            lo, hi = 0, self.depth[head]+1
            while lo+1 < hi:
                middle = (lo+hi)//2
                ancestor = self._head(head, middle)
                if self.weights[self.paths[ancestor][0]] <= target:
                    lo = middle
                else:
                    hi = middle
            path = self._head(head, lo)
            if path != head:
                below = self._head(head, lo+1)
                limit = self.parent[self.paths[below][0]]
                target = min(target, self.weights[limit])
            i = self.paths[path][self.ranks[path].floor(target)]
        return self.labels.values[i-1] if i else None


class Catalogs:
    """Synchronous base-radix static-to-dynamic reference. Old results always filter by birth."""

    def __init__(self, radix, key_bits, time_bits):
        require(type(radix) is int and radix >= 2, "invalid private catalog radix")
        self.radix, self.key_bits, self.time_bits = radix, key_bits, time_bits
        self.levels = []

    def add(self, key, born):
        items, capacity, level = [(key, born)], self.radix, 0
        while level < len(self.levels):
            old = self.levels[level]
            if old is not None:
                items = old.items + items
            if len(items) < capacity:
                break
            capacity *= self.radix
            level += 1
        new = Catalog(items, self.key_bits, self.time_bits)
        for prior in range(level):
            self.levels[prior] = None
        if level == len(self.levels):
            self.levels.append(new)
        else:
            self.levels[level] = new

    def find(self, key, time):
        answer = None
        for catalog in self.levels:
            if catalog is not None:
                value = catalog.find(key, time)
                if value is not None and (answer is None or value > answer):
                    answer = value
        return answer
