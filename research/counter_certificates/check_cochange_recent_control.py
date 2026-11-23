"""Compare exact calendar refinement with grouping by the last changed release under identical update masks."""

import json
from hashlib import sha256
from types import SimpleNamespace

from check_cochange_layout_cost import reverse
from check_cochange_source import AREA, flat_update
from cochange_archive_storage import directory
from cochange_merkle_map import EMPTY, Ref, Session
from cochange_posting_index import refine
from cochange_recent_control import apply


def trace(g, s, cycles, *, reset):
    n = g * s
    groups = {k: EMPTY for k in ("learned", "recent", "keep-complete")}
    birth = dict(groups)
    locations = {k: {} for k in groups}
    stores = {k: {} for k in groups}
    roots = {k: [] for k in groups}
    costs = {k: [] for k in groups}
    flat_root, oracle = EMPTY, EMPTY
    flat_nodes, oracle_nodes = {}, {}
    flat, future, flat_roots, oracle_roots, values = [], [], [], [], {}
    schedule = [range(n)]
    for _ in range(cycles):
        if reset:
            schedule.append(range(n))
        schedule.extend(range(reverse(i, g), n, g) for i in range(g))
    for e, indexes in enumerate(schedule, 1):
        rows = []
        for idx in indexes:
            after = sha256(e.to_bytes(8, "big") + idx.to_bytes(8, "big")).digest()
            rows.append((idx, values.get(idx), after))
            values[idx] = after
        flat_root, base = flat_update(flat_nodes, flat_root, rows)
        oracle, prior = flat_update(oracle_nodes, oracle,
                                    [((k % g) * s + k // g, old, after) for k, old, after in rows])
        flat.append(base.creations); future.append(prior.creations)
        flat_roots.append(flat_root); oracle_roots.append(oracle)
        for name in groups:
            session = Session(store=stores[name])
            hints = [locations[name].get(k) for k, _, _ in rows]
            if name == "learned":
                b, v, changed, _ = refine(session, birth[name], groups[name], rows, hints, migrate_owners=False)
                locations[name].update((k, int.from_bytes(after, "big")) for k, _, after in changed)
            else:
                b, v, changed = apply(session, birth[name], groups[name], rows, hints, e, keep_complete=name == "keep-complete")
                checker = Session(proof=session.emitted)
                assert apply(checker, birth[name], groups[name], rows, hints, e, keep_complete=name == "keep-complete")[:2] == (b,v)
                checker.finish()
                locations[name].update(changed)
            birth[name], groups[name] = b, v
            roots[name].append(SimpleNamespace(births=b, groups=v))
            costs[name].append(session.creations)
    for name in groups:
        r = Session(store=stores[name])
        for k, value in values.items():
            group_root = r.find(groups[name], locations[name][k])
            assert r.find(Ref.read(group_root), k) == value
    costs.update(flat=flat, oracle=future)
    after = 1 + g + int(reset)
    return dict(groups=g, members_per_group=s, cycles=cycles, dense_resets=reset,
                constructed={k:sum(v) for k, v in costs.items()},
                after_first_cycle={k:sum(v[after:]) for k, v in costs.items()},
                directory_bytes={**{k:directory(roots[k], stores[k], grouped=True)["bytes"] for k in groups},
                                 "flat":directory(flat_roots, flat_nodes, grouped=False)["bytes"],
                                 "oracle":directory(oracle_roots, oracle_nodes, grouped=False)["bytes"]})


if __name__ == "__main__":
    result = [trace(32, 16, 5, reset=add) for add in (False, True)]
    (AREA / "recent.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
