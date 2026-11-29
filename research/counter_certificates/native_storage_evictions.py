"""Choose digest deletions by exact extra work per guaranteed reclaimed byte."""

from heapq import heapify, heappop, heappush
from math import lcm

from packed_digit_runs import require


def reduce_bytes(graph, selected, paid, protected, need_bytes, reclaim):
    kept, fixed = set(selected), set(paid)
    held = kept | fixed
    choices = kept - set(protected)
    scales = {reclaim(u) for u in choices}
    require(all(v > 0 for v in scales), "every allowed eviction must reclaim storage")
    unit = lcm(*scales)
    need, work = graph.factors(held)
    def slope(u):
        return need[u]*work[u]*(unit//reclaim(u))
    queue = [(slope(u),u) for u in choices]
    heapify(queue)
    recovered = removed = loss = 0
    while recovered < need_bytes and queue:
        old,u = heappop(queue)
        now = slope(u)
        require(now>=old,"native eviction loss decreased after removing a cache word")
        if queue and (now,u)>queue[0]:
            heappush(queue,(now,u))
            continue
        held.remove(u)
        kept.remove(u)
        loss += need[u]*work[u]
        removed += 1
        recovered += reclaim(u)
        for edges, field, delta in ((graph.parents,work,work[u]),(graph.child,need,need[u])):
            if delta:
                todo = list(edges[u])
                while todo:
                    v = todo.pop()
                    field[v] += delta
                    if v not in held:
                        todo.extend(edges[v])
    require(recovered>=need_bytes and graph.cost(held)-graph.cost(set(selected)|fixed)==loss,
            "the selected cache cannot reclaim the requested space while protecting the declared time floor")
    return kept, dict(removed=removed, guaranteed_bytes_reclaimed=recovered)
