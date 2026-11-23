"""Strong last-change-release controls with real balanced binary map operations and no mutable owner commitment."""

from collections import defaultdict

from cochange_merkle_map import Ref
from cochange_posting_index import word
from packed_digit_runs import require


def apply(session, births, groups, rows, assignment, epoch, *, keep_complete):
    changed = defaultdict(list)
    new = []
    for (key, prior, after), gid in zip(rows, assignment, strict=True):
        if prior is None:
            require(gid is None, "new source key has an old release")
            new.append((key, None, word(0)))
        else:
            require(gid is not None, "last-update bucket omitted")
            changed[gid].append((key, prior, after))
    births = session.update(births, sorted(new))
    top, relocate, pooled = [], {}, [(k, after) for k, prior, after in rows if prior is None]
    for gid, delta in sorted(changed.items()):
        old_value = session.find(groups, gid)
        prior = Ref.read(old_value)
        delta.sort()
        require(len(delta) <= prior.count, "too many source changes")
        if 2 * len(delta) <= prior.count and len(delta) != prior.count:
            rest = session.update(prior, [(k, old, None) for k, old, _ in delta])
        else:
            expected = {k: old for k, old, _ in delta}
            survivors = []
            for k, old in session.enumerate(prior):
                if k in expected:
                    require(expected.pop(k) == old, "wrong earlier posting in recent-update bucket")
                else:
                    survivors.append((k, old))
            require(not expected, "a changed key is not in its asserted old bucket")
            if not survivors and (keep_complete or len(changed) == 1 and not new):
                updated = session.build([(k, after) for k, _, after in delta])
                top.append((gid, old_value, updated.wire()))
                continue
            rest = session.build(survivors)
        top.append((gid, old_value, rest.wire() if rest.count else None))
        pooled.extend((k, after) for k, _, after in delta)
    if pooled:
        pooled.sort()
        top.append((epoch, None, session.build(pooled).wire()))
        relocate.update((k, epoch) for k, _ in pooled)
    top.sort()
    groups = (session.update(groups, top) if any(prior is None or after is None for _, prior, after in top)
              else session.replace(groups, top))
    return births, groups, relocate
