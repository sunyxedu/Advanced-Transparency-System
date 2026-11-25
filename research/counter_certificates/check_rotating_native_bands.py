"""Check version lifetimes, disjoint honest query subcircuits and a reordered control."""

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import pack

from rotating_native_bands import History, candidates, frontier, leaf_digest, recover_sweep, walk


def last_write(date, ordinal, width):
    if date <= ordinal:
        return 0
    return ordinal + 1 + (date - ordinal - 1) // width * width


def verify_compact(history, date, targets, hidden):
    """Verify against the issued digest and the independently reconstructed raw values."""
    requested = set(targets)
    accessed = set()
    cut = set()
    source_order = {key: i for i, key in enumerate(history.cycle)}

    def evaluate(node):
        bounds = (node.start, node.end)
        if bounds in hidden:
            cut.add(bounds)
            return hidden[bounds], False
        if node.size == 1:
            rank = node.start
            if rank not in requested:
                raise ValueError("unrequested uncovered leaf")
            accessed.add(rank)
            key = history.layout[rank]
            return leaf_digest(key, last_write(date, source_order[key], history.width)), True
        left, right = node.left, node.right
        x, opened_left = evaluate(left)
        y, opened_right = evaluate(right)
        if not (opened_left or opened_right):
            raise ValueError("nonmaximal compact proof")
        return sha256(b"ASbranch" + pack(">Q32sQ32s", left.size, x, right.size, y)).digest(), True

    pinned = history.roots[date]
    if evaluate(pinned) != (pinned.digest, True) or accessed != requested or cut != set(hidden):
        raise ValueError("invalid old compact opening")


def check_block(nodes, hidden, gates, free, selected):
    if not nodes or len(nodes) != gates or nodes[0].digest not in hidden:
        raise ValueError("missing a genuine sibling at the block root")
    permitted = {nodes[0].digest}
    charged = set()
    for node in nodes:
        if node.digest not in permitted or node.left is None or node.digest in charged:
            raise ValueError("disconnected or repeated internal gate")
        if node.size * gates < nodes[0].size:
            raise ValueError("charged gate is too small")
        charged.add(node.digest)
        permitted.update((node.left.digest, node.right.digest))
    if charged & (selected | free):
        raise ValueError("a charged gate overlaps prior evidence")
    selected.update(charged)


def scan_history(history):
    first = {}
    last = {}
    visits = Counter()
    shapes = set()
    longest = 0
    height = 0
    for date, root in history.roots.items():
        forks = []
        stack = [(root, 0)]
        while stack:
            node, depth = stack.pop()
            height = max(height, depth)
            if node.size == 1:
                continue
            h = node.digest
            first.setdefault(h, date)
            last[h] = date
            visits[h] += 1
            forks.append((node.start, node.left.end, node.end))
            stack.extend(((node.left, depth + 1), (node.right, depth + 1)))
        shapes.add(tuple(forks))
    reappeared = 0
    for digest in first:
        node = history.nodes[digest]
        span = (last[digest] - first[digest]) // history.batch + 1
        reappeared += span > visits[digest]
        longest = max(longest, (last[digest] - first[digest]) * node.size)
        if (last[digest] - first[digest]) * node.size > 4 * history.width:
            raise AssertionError("a native version survived an update in its interval")
    return dict(geometries=len(shapes), max_height=height, distinct_inner=len(first),
                versions_reappearing=reappeared, max_raw_lifetime_times_size=longest)


def check_ordered(width, writes, batch, mode, gates, seed):
    hist = History(width, writes, batch, mode)
    summary = scan_history(hist)
    if mode != "fixed":
        assert summary["geometries"] > 1
    rng = Random(seed)
    eligible = list(range(width, writes - width + 1, batch))
    dates = sorted(rng.sample(eligible, max(1, len(eligible) // 3)))
    free = {n.digest for t in (0, writes) for n in walk(hist.roots[t])}
    free.update(n.digest for n in hist.roots.values())
    selected = set()
    all_blocks = []
    cases = []
    for date in dates:
        targets = sorted(rng.sample(range(width), batch))
        root = hist.roots[date]
        hidden = {(v.start, v.end): v.digest for v, _ in frontier(root, targets)}
        verify_compact(hist, date, targets, hidden)
        blocks = candidates(root, targets, gates)
        cases.append((date, targets, hidden, blocks))
        all_blocks.extend(blocks)
    frequency = Counter(n.digest for block in all_blocks for n in block)
    transcript = []
    rejected = 0
    for date, targets, hidden, blocks in cases:
        words = set(hidden.values())
        accepted = []
        for block in blocks:
            if any(frequency[n.digest] != 1 for n in block):
                continue
            check_block(block, words, gates, free, selected)
            accepted.append([n.digest.hex() for n in block])
            if rejected == 0:
                for forged in (block, tuple(reversed(block))):
                    try:
                        check_block(forged, words, gates, free, selected.copy())
                    except ValueError:
                        rejected += 1
                    else:
                        raise AssertionError("accepted a reused or wrongly rooted block")
                wrong = hidden.copy()
                corrupt = next(iter(wrong))
                wrong[corrupt] = bytes(32)
                try:
                    verify_compact(hist, date, targets, wrong)
                except ValueError:
                    rejected += 1
                else:
                    raise AssertionError("accepted a wrong original sibling")
                sibling = block[0]
                refined = hidden.copy()
                del refined[sibling.start, sibling.end]
                for child in (sibling.left, sibling.right):
                    refined[child.start, child.end] = child.digest
                try:
                    verify_compact(hist, date, targets, refined)
                except ValueError:
                    rejected += 1
                else:
                    raise AssertionError("accepted nonmaximal siblings against a valid root")
        transcript.append([date, hist.roots[date].digest.hex(), targets, accepted])
    count = len(selected) // gates
    assert count > 0 and rejected == 4
    summary.update(width=width, writes=writes, updated_and_queried=batch, policy=mode,
                   gates_per_block=gates, queries=len(dates), candidate_blocks=len(all_blocks),
                   globally_isolated_blocks=count, distinct_charged=len(selected),
                   negative_controls=rejected,
                   transcript_sha256=sha256(json.dumps(transcript, separators=(",", ":")).encode()).hexdigest())
    return summary, transcript


def check_reordered(width, writes, batch, seed):
    hist = History(width, writes, batch, mode="fixed", key_order="temporal")
    checkpoints = {n.digest for t in range(0, writes + 1, width) for n in walk(hist.roots[t])}
    assert len(checkpoints) <= (1 + writes // width) * (2 * width - 1)
    rng = Random(seed)
    counters = defaultdict(int)
    largest = 0
    for date in range(writes + 1):
        if date % batch:
            continue
        start = (date // width) * width
        end = min(writes, start + width)
        queries = [list(range(width))] if date in (0, writes) else []
        for k in {1, batch}:
            queries.extend([rng.sample(range(width), k) for _ in range(2)])
        for targets in queries:
            # A still-open current cycle can serve the same old date causally.
            for available in {date, end, date + ((end - date) // (2 * batch)) * batch}:
                hidden, hashes = recover_sweep(hist.roots[start], hist.roots[available],
                                               date - start, targets)
                verify_compact(hist, date, targets, hidden)
                assert hashes <= width.bit_length() - 1
                largest = max(hashes, largest)
                counters["queries"] += 1
                counters["fresh_hashes"] += hashes
                counters["sibling_words"] += len(hidden)
    return dict(width=width, writes=writes, batch=batch, complete_checkpoint_words=len(checkpoints),
                extra_working_snapshot_words=2 * width - 1, max_fresh_hashes=largest, **counters)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    ordered = []
    certificates = []
    for width, batch, gates in [(128, 1, 3), (256, 4, 2), (256, 8, 2)]:
        for mode in ("fixed", "online", "lookahead"):
            result, cert = check_ordered(width, 4 * width, batch, mode, gates, 9162)
            ordered.append(result)
            certificates.append(cert)
    reordered = [check_reordered(128, 512, k, 9162) for k in (1, 4, 8)]
    report = dict(ordered=ordered, reordered=reordered)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "check.json").write_text(json.dumps(report, indent=2) + "\n")
        (args.out / "certificates.json").write_text(json.dumps(certificates, separators=(",", ":")) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
