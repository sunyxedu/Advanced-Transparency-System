"""Static sparse predecessor lookup on the ordinals of the published checkpoints."""

from packed_digit_runs import require


class Versions:
    def __init__(self, pairs, bits, table_bits):
        self.first, self.last = pairs[0][0], pairs[-1][0]
        self.maximum = pairs[-1][1]
        self.table, self.children, self.summary = None, None, None
        if self.first == self.last:
            return
        if bits <= table_bits:
            self.table = []
            i, previous = 0, None
            for coordinate in range(1 << bits):
                if i < len(pairs) and pairs[i][0] == coordinate:
                    previous = pairs[i][1]
                    i += 1
                self.table.append(previous)
            return
        self.half = bits//2
        clusters = {}
        for coordinate, row in pairs:
            high, low = divmod(coordinate, 1 << self.half)
            clusters.setdefault(high, []).append((low, row))
        self.children = {high: Versions(lows, self.half, table_bits) for high, lows in clusters.items()}
        # Increasing input times introduce the high halves in increasing order.
        maxima = [(high, child.maximum) for high, child in self.children.items()]
        self.summary = Versions(maxima, bits-self.half, table_bits)

    def find(self, coordinate):
        node, levels = self, 0
        while True:
            levels += 1
            if coordinate < node.first:
                return None, levels
            if coordinate >= node.last:
                return node.maximum, levels
            if node.table is not None:
                return node.table[coordinate], levels
            high, low = divmod(coordinate, 1 << node.half)
            child = node.children.get(high)
            if child is not None and low >= child.first:
                node, coordinate = child, low
            else:
                node, coordinate = node.summary, high-1


class CutLocator:
    def __init__(self, records, cuts):
        require(all(type(c) is int and 0 <= c <= len(records) for c in cuts) and
                all(a <= b for a, b in zip(cuts, cuts[1:])), 'ordered raw checkpoints')
        self.count, self.records = len(cuts), []
        changes, column, input_size = {}, 0, len(records)
        for row, (keys, payload) in enumerate(records):
            require(type(keys) is tuple and type(payload) is bytes, 'raw projection')
            input_size += len(keys)
            self.records.append(payload)
            while column < self.count and cuts[column] <= row:
                column += 1
            for key in keys:
                require(type(key) is int and key >= 0, 'normalized identifier')
                if column < self.count:
                    versions = changes.setdefault(key, [])
                    if versions and versions[-1][0] == column:
                        versions[-1] = column, row
                    else:
                        versions.append((column, row))
        self.table_bits = max(1, max(1, input_size.bit_length()).bit_length()-1)
        self.cut_bits = max(1, (max(1, self.count)-1).bit_length())
        self.keys = {key: Versions(pairs, self.cut_bits, self.table_bits) for key, pairs in changes.items()}

    def latest(self, key, cut_ordinal):
        require(type(key) is int and key >= 0 and type(cut_ordinal) is int and 0 <= cut_ordinal < self.count,
                'original-cut request')
        node = self.keys.get(key)
        row, levels = (None, 0) if node is None else node.find(cut_ordinal)
        answer = None if row is None else (row, self.records[row])
        return answer, levels
