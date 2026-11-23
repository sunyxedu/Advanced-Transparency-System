"""Check joint historical proof costs for independently changing SHA-routed prefixes."""

from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from balance_radix import Head
import bulk_patricia_source as disk
from check_bulk_patricia_source import ROOT
from check_historical_hot_directory import assure, groups, subset_files
from ct_balance_log import route
from historical_hot_directory import FullHistory
from historical_prefix_corridors import PrefixCorridors, allocate
import single_posting_merkle as pat


def prefix_corridors():
    allocation_checks = 0
    for lengths in product(range(4), repeat=3):
        choices = [(sum(n // (t + 1) for n, t in zip(lengths, ts)), sorted(ts, reverse=True))
                   for ts in product(*(range(n + 1) for n in lengths))]
        for k in range(1, 4):
            for T in range(8):
                best, _ = allocate(lengths, k, T)
                assert best == min(cost for cost, limits in choices if sum(limits[:k]) <= T)
                allocation_checks += 1

    prefix_names = [[] for _ in range(4)]
    i = 0
    while any(len(chunk) < 8 for chunk in prefix_names):
        name = f'corridor-source-{i}'.encode(); i += 1
        chunk = prefix_names[route(name) >> 254]
        if len(chunk) < 8:
            chunk.append(name)
    hot = []
    for chunk in prefix_names:
        local = pat.Directory()
        for name in chunk:
            local.put(route(name), Head(1, 1, bytes(32)))
        hot.append(max(chunk, key=lambda name: len(local.open(route(name)).siblings)))
    epochs = 4
    labels = [[k] for group in prefix_names for k in group] + [[key] for _ in range(epochs) for key in hot]
    rows = [str(i).encode() for i in range(len(labels))]
    dates = [32 + 4 * i for i in range(epochs + 1)]
    original = list(zip(rows, labels))
    jobs = []
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'index'
        disk.build(path, rows, dates, groups(labels))
        history = FullHistory(path)
        with disk.Reader(path) as full, subset_files(path, tmp) as posting_only:
            for cap in (1, 2, 4):
                for budget in (0, 1, 3, 7, 15):
                    cache = PrefixCorridors(history, 1, epochs + 1, budget, cap, 2)
                    worst = 0
                    for t in range(2, epochs + 2):
                        extremes = []
                        for group in prefix_names:
                            best = max((cache.evidence(t, [route(key)])[1], key) for key in group)
                            extremes.append(best)
                        selected = sorted(extremes, reverse=True)[:cap]
                        chosen = [key for _, key in selected]
                        total = sum(fresh for fresh, _ in selected)
                        assert total == assure(cache, full, posting_only, t, chosen, original) <= budget
                        worst = max(worst, total)
                    jobs.append(dict(cache.metrics, max_keys=cap, budget=budget, achieved_fresh_max=worst))
    return dict(allocation_oracles=allocation_checks, per_epoch_independent_updates=4, epochs=epochs, jobs=jobs)


if __name__ == '__main__':
    result = prefix_corridors()
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT/'prefix-corridors.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
