"""Exercise repeated partial group pooling against historical signature refinement and fixed permutations."""

from collections import deque
from hashlib import sha256
import json
from random import Random

from check_cochange_source import AREA, flat_update
from cochange_merkle_map import EMPTY, Session
from cochange_posting_index import refine
from cochange_recent_control import apply


def source(m):
    rng = Random(12771 + m)
    donors = deque([list(range(i * m, (i + 1) * m)) for i in range(m - 1)])
    reservoir = list(range(m * (m - 1), m * (m - 1) + m * m + 1))
    count = reservoir[-1] + 1
    updates = [tuple(range(count)), *(tuple(v) for v in donors)]
    for step in range(m * m):
        if step >= m:
            assert sorted(map(len, donors)) == list(range(2, m + 1))
        picked = [old.pop(rng.randrange(len(old))) for old in donors]
        picked.append(reservoir.pop(rng.randrange(len(reservoir))))
        donors.popleft()
        donors.append(picked.copy())
        updates.append(tuple(picked))
    return count, updates


def audit(m, s):
    count, updates = source(m)
    signatures = [tuple(e for e, seen in enumerate(updates) if k in seen) for k in range(count)]
    ranking = {k:i for i, k in enumerate(sorted(range(count), key=lambda k: (signatures[k], k)))}
    labels = ("learned", "recent", "keep-complete", "fixed", "oracle")
    stores = {k: {} for k in labels}
    roots = dict.fromkeys(labels, EMPTY)
    owners = dict.fromkeys(labels[:3], EMPTY)
    current = {k: {} for k in labels[:3]}
    history = {k: [] for k in labels}
    values = {}
    for e, chosen in enumerate(updates, 1):
        rows = []
        for level in range(s):
            for atom in chosen:
                k = level * count + atom
                value = sha256(k.to_bytes(8, "big") + e.to_bytes(8, "big")).digest()
                rows.append((k, values.get(k), value))
                values[k] = value
        for name in labels:
            if name in ("fixed", "oracle"):
                modified = (rows if name == "fixed" else [(ranking[k % count] * s + k // count, old, value)
                                                           for k, old, value in rows])
                roots[name], writer = flat_update(stores[name], roots[name], modified)
            else:
                writer = Session(store=stores[name])
                hints = [current[name].get(k) for k, _, _ in rows]
                if name == "learned":
                    owners[name], roots[name], moves, _ = refine(writer, owners[name], roots[name], rows, hints,
                                                                  migrate_owners=False)
                    current[name].update((k, int.from_bytes(new, "big")) for k, _, new in moves)
                else:
                    owners[name], roots[name], moves = apply(writer, owners[name], roots[name], rows, hints, e,
                                                             keep_complete=name == "keep-complete")
                    current[name].update(moves)
            history[name].append((writer.creations, len(writer.emitted)))
    result = {}
    for name in labels:
        by = history[name]
        result[name] = dict(total_new=sum(x[0] for x in by), total_old_open=sum(x[1] for x in by),
                            last_half_new=sum(x[0] for x in by[-(m * m // 2):]),
                            last_half_old_open=sum(x[1] for x in by[-(m * m // 2):]))
    return dict(donors_plus_reservoir=m, members_per_atom=s, atoms=count, true_signature_classes=len(set(signatures)),
                keys=count*s, release_count=len(updates), raw_distinct_key_changes=sum(map(len, updates))*s, costs=result)


if __name__ == "__main__":
    rows = [audit(m, 8) for m in (5, 9, 13)]
    (AREA / "repool.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(json.dumps(rows))
