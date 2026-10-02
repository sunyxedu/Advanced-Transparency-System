"""Exact published-epoch persistence accounting; a baseline model, not a log backend."""
import argparse
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
from pathlib import Path
import struct


def digest(data):
    return hashlib.sha256(data).digest()


@dataclass
class Node:
    epoch: int
    hash: bytes
    key: int | None = None
    count: int = 0
    head: bytes = b""
    last: int = 0
    bit: int = -1
    left: int = -1
    right: int = -1


class EpochTrie:
    def __init__(self, bits):
        assert 0 < bits <= 256 and bits % 8 == 0
        self.bits, self.epoch, self.root, self.nodes = bits, 0, None, []
        self.hashes = self.copies = self.searches = self.insertion_scans = 0

    def key_bytes(self, key):
        return self.bits.to_bytes(2, "big") + key.to_bytes(self.bits // 8, "big")

    def side(self, key, bit):
        return (key >> (self.bits - 1 - bit)) & 1

    def hashed(self, data):
        self.hashes += 1
        return digest(data)

    def leaf_hash(self, node):
        return self.hashed(b"epoch-union/leaf/v1\0" + self.key_bytes(node.key) + node.count.to_bytes(8, "big")
                           + node.head + node.last.to_bytes(8, "big"))

    def branch_hash(self, node):
        return self.hashed(b"epoch-union/branch/v1\0" + self.bits.to_bytes(2, "big") + node.bit.to_bytes(2, "big")
                           + self.nodes[node.left].hash + self.nodes[node.right].hash)

    def allocate(self, node):
        self.nodes.append(node)
        return len(self.nodes) - 1

    def owned(self, index):
        if self.nodes[index].epoch == self.epoch:
            return index
        self.copies += 1
        return self.allocate(replace(self.nodes[index], epoch=self.epoch))

    def append(self, key, position, record):
        assert 0 <= key < 1 << self.bits
        path, terminal = [], self.root
        while terminal is not None and self.nodes[terminal].key is None:
            node = self.nodes[terminal]
            direction = self.side(key, node.bit)
            path.append((terminal, direction))
            terminal = node.right if direction else node.left
            self.searches += 1
        same = terminal is not None and self.nodes[terminal].key == key
        if same:
            current = self.owned(terminal)
            leaf = self.nodes[current]
        else:
            leaf = Node(self.epoch, b"", key=key)
            leaf.head = self.hashed(b"epoch-union/empty-chain/v1\0" + self.key_bytes(key))
            current = self.allocate(leaf)
        leaf.count += 1
        leaf.last = position
        leaf.head = self.hashed(b"epoch-union/chain/v1\0" + self.key_bytes(key) + leaf.head
                                + position.to_bytes(8, "big") + len(record).to_bytes(8, "big") + record)
        leaf.hash = self.leaf_hash(leaf)
        if terminal is not None and not same:
            split = self.bits - (self.nodes[terminal].key ^ key).bit_length()
            split_at = 0
            for index, _ in path:
                self.insertion_scans += 1
                if self.nodes[index].bit >= split:
                    break
                split_at += 1
            subtree = path[split_at][0] if split_at < len(path) else terminal
            path = path[:split_at]
            left, right = (subtree, current) if self.side(key, split) else (current, subtree)
            node = Node(self.epoch, b"", bit=split, left=left, right=right)
            node.hash = self.branch_hash(node)
            current = self.allocate(node)
        for index, direction in reversed(path):
            parent = self.owned(index)
            node = self.nodes[parent]
            if direction:
                node.right = current
            else:
                node.left = current
            node.hash = self.branch_hash(node)
            current = parent
        self.root = current

    def publish(self):
        result = self.root
        self.epoch += 1
        return result

    def inspect(self, root):
        """Recompute from retained node contents; do not trust cached old hashes."""
        reachable, values, maximum_depth = set(), {}, 0

        def visit(index, depth, lower_bit):
            nonlocal maximum_depth
            if index is None:
                return digest(b"epoch-union/empty/v1\0" + self.bits.to_bytes(2, "big"))
            assert index not in reachable
            reachable.add(index)
            n = self.nodes[index]
            if n.key is not None:
                assert n.key not in values and n.count > 0
                values[n.key] = (n.count, n.head, n.last)
                maximum_depth = max(maximum_depth, depth)
                data = (b"epoch-union/leaf/v1\0" + self.key_bytes(n.key) + n.count.to_bytes(8, "big")
                        + n.head + n.last.to_bytes(8, "big"))
            else:
                assert lower_bit < n.bit < self.bits
                left = visit(n.left, depth + 1, n.bit)
                right = visit(n.right, depth + 1, n.bit)
                data = b"epoch-union/branch/v1\0" + self.bits.to_bytes(2, "big") + n.bit.to_bytes(2, "big") + left + right
            value = digest(data)
            assert value == n.hash
            return value

        root_hash = visit(root, 0, -1)
        return root_hash, values, reachable, maximum_depth


def reference(bits, stream, touched):
    """Rebuild sorted key partitions and byte encodings from the original stream."""
    states = {}
    for position, (key, record) in enumerate(stream):
        encoded = struct.pack(">H", bits) + key.to_bytes(bits // 8, "big")
        if key not in states:
            states[key] = (0, digest(b"epoch-union/empty-chain/v1\0" + encoded), 0)
        count, head, _ = states[key]
        head = digest(b"epoch-union/chain/v1\0" + encoded + head + struct.pack(">QQ", position, len(record)) + record)
        states[key] = (count + 1, head, position)

    def build(keys):
        if not keys:
            return digest(b"epoch-union/empty/v1\0" + struct.pack(">H", bits)), 0, False
        if len(keys) == 1:
            key = keys[0]
            count, head, last = states[key]
            data = (b"epoch-union/leaf/v1\0" + struct.pack(">H", bits) + key.to_bytes(bits // 8, "big")
                    + struct.pack(">Q", count) + head + struct.pack(">Q", last))
            changed = key in touched
            return digest(data), int(changed), changed
        split = next(j for j in range(bits) if (keys[0] >> (bits - 1 - j)) != (keys[-1] >> (bits - 1 - j)))
        mid = next(i for i, key in enumerate(keys) if key & (1 << (bits - 1 - split)))
        left, a, x = build(keys[:mid])
        right, b, y = build(keys[mid:])
        data = b"epoch-union/branch/v1\0" + struct.pack(">HH", bits, split) + left + right
        return digest(data), a + b + int(x or y), x or y

    root, union, _ = build(sorted(states))
    return root, states, union


def run_stream(keys, ends, bits=8):
    model = EpochTrie(bits)
    stream = [(key, bytes([i % 3, 0, 255])) for i, key in enumerate(keys)]
    old = []
    start = published = allocations = 0
    max_depth = 0
    # Include initial and repeated empty publications, with no tree allocations.
    for end in [0, 0, *itertools.chain.from_iterable((end, end) for end in ends)]:
        before = len(model.nodes)
        touched = set(keys[start:end])
        for position in range(start, end):
            model.append(keys[position], position, stream[position][1])
        expected, values, union = reference(bits, stream[:end], touched)
        root = model.publish()
        actual, actual_values, reachable, depth = model.inspect(root)
        assert (actual, actual_values) == (expected, values)
        assert len(model.nodes) - before == union
        assert set(range(before, len(model.nodes))) <= reachable
        assert union <= min(2 * len(values) - 1, (bits + 1) * len(touched)) if touched else union == 0
        old.append((root, expected, values))
        start = end
        published += 1
        allocations += union
        max_depth = max(max_depth, depth)
    assert start == len(keys) and allocations == len(model.nodes)
    for root, expected, values in old:
        actual, actual_values, _, _ = model.inspect(root)
        assert (actual, actual_values) == (expected, values)
    return {"events": len(keys), "published_roots": published, "nonempty_epochs": len(ends), "retained_nodes": len(model.nodes),
            "allocated_copies": model.copies, "append_hash_calls": model.hashes, "search_branch_visits": model.searches,
            "insertion_split_scans": model.insertion_scans,
            "maximum_radix_depth": max_depth, "final_root": model.inspect(model.root)[0].hex()}


def balanced_union(height, keys):
    return sum(len({key >> (height - depth) for key in keys}) for depth in range(height + 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    exhaustive = roots = 0
    for length in range(6):
        for keys in itertools.product([0, 1, 128, 255], repeat=length):
            for mask in range(1 << max(0, length - 1)):
                ends = [i for i in range(1, length) if mask & (1 << (i - 1))] + ([length] if length else [])
                result = run_stream(keys, ends)
                exhaustive += 1
                roots += result["published_roots"]
    print(json.dumps({"exhaustive_stream_partitions": exhaustive, "original_published_roots": roots}), flush=True)
    samples = []
    for pattern in ["fresh", "hot", "cycle17", "skew8", "skew256"]:
        bits = 256 if pattern == "skew256" else 16 if pattern == "fresh" else 8
        length = 515 if pattern == "skew256" else 257
        keys = [(i if pattern == "fresh" else 0 if pattern == "hot" else i % 17 if pattern == "cycle17"
                 else 0 if i % (bits + 1) == 0 else 1 << (i % (bits + 1) - 1)) for i in range(length)]
        for width in [1, 2, 3, 7, 16, 64, length]:
            ends = list(range(width, len(keys), width)) + [len(keys)]
            samples.append({"pattern": pattern, "epoch_width": width, "key_bits": bits, **run_stream(keys, ends, bits)})
    assert max(r["maximum_radix_depth"] for r in samples) == 256
    for pattern in ["fresh", "hot", "cycle17", "skew8", "skew256"]:
        rows = [r for r in samples if r["pattern"] == pattern]
        assert len({r["final_root"] for r in rows}) == 1
        assert len({r["append_hash_calls"] for r in rows}) == 1
        assert len({r["search_branch_visits"] for r in rows}) == 1
        assert len({r["insertion_split_scans"] for r in rows}) == 1
    balanced_cases = attainment_cases = 0
    for height in range(5):
        leaves = 1 << height
        largest = [0] * (leaves + 1)
        for mask in range(1 << leaves):
            keys = [i for i in range(leaves) if mask & (1 << i)]
            actual = balanced_union(height, keys)
            bound = sum(min(1 << j, len(keys)) for j in range(height + 1))
            assert actual <= bound
            largest[len(keys)] = max(largest[len(keys)], actual)
            balanced_cases += 1
        for count in range(leaves + 1):
            assert largest[count] == sum(min(1 << j, count) for j in range(height + 1))
    for height in range(11):
        leaves = 1 << height
        reverse = [int(f"{i:0{height}b}"[::-1], 2) if height else 0 for i in range(leaves)]
        for count in range(leaves + 1):
            assert balanced_union(height, reverse[:count]) == sum(min(1 << j, count) for j in range(height + 1))
            attainment_cases += 1
    aggregate_cases = 0
    for height in range(5):
        leaves = 1 << height
        bounds = [sum(min(1 << j, m) for j in range(height + 1)) for m in range(leaves + 1)]
        for epochs in range(1, 5):
            for changed in itertools.product(range(leaves + 1), repeat=epochs):
                total = sum(changed)
                if total:
                    # Exact integer form of U <= M*(2+log2(D*E/M)).
                    union = sum(bounds[m] for m in changed)
                    assert (1 << union) * total ** total <= (4 * leaves * epochs) ** total
                aggregate_cases += 1
    evidence = {"kind": "published-epoch-patricia-path-union-structural-diagnostic", "passed": True,
                "scope": "generation-owned compressed radix tree; copy on first epoch mutation, mutate owned nodes thereafter; original published roots only; not integrated into a raw log",
                "theory": "epoch allocations equal final-tree root-to-touched-key path union U_e; U_e<=min(2*D_e-1,(kappa+1)*m_e); balanced fixed-universe exact worst case sum_j min(2^j,m_e)",
                "checks": "repeated empty publications at nonempty boundaries, repeated deep-key mutations in 256-bit skew fixtures; separate source-only key/count/chain-head/last-position and SHA-256 encoding rebuild; allocation deltas equal final unions; every new node survives final epoch tree; all old roots recomputed from node contents after later appends; empty publications allocate no nodes; exact maximum radix depth 256",
                "exhaustive_stream_partitions": exhaustive, "exhaustive_original_published_roots": roots,
                "exhaustive_alphabet": [0, 1, 128, 255], "exhaustive_max_events": 5,
                "balanced_subsets": balanced_cases, "bit_reversal_attainment_cases": attainment_cases,
                "balanced_aggregate_integer_checks": aggregate_cases,
                "samples": samples,
                "work_limitation": "identical sample source streams perform identical searches/hash calls at every epoch width; allocation sharing alone does not defer hash work; diagnostic rebuild/inspection costs excluded from model counters and not measured as speed",
                "not_validated": ["novelty or SOTA", "actual native heap or latency", "full raw source/index/certificate interface", "unpublished historical roots", "balanced-depth bound for arbitrary Patricia keys", "hash deferral or publication deadlines", "exact allocation counts of the LegoLog Go implementation"],
                "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "balanced_subsets": balanced_cases, "bit_reversal_attainment_cases": attainment_cases,
                      "balanced_aggregate_integer_checks": aggregate_cases, "structured_streams": len(samples), "evidence": str(args.evidence)}), flush=True)


if __name__ == "__main__":
    main()
