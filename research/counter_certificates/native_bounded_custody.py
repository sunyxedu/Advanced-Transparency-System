"""Physical custody of planned historical literal heads and parent equations."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from native_bounded_cache import Plan, bounds, literal_controls, prune_components, prune_mixed
from native_parent_words import ZERO, factor, present, xor
from packed_digit_runs import require
from vindex_dated_storage import _Sections, _packed, _rank, _write


MAGIC = b'VIbound1'


def write(history, path, budget, mixed):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    j, pairs = history.branch_rows, history.pairs
    roots = [i-1 for i in history.root_ids]
    plan = Plan(pairs,roots,budget,mixed=mixed)
    literals, edges = plan.literals, plan.edges
    evidence = None
    if not mixed:
        literals, evidence = literal_controls(history, roots, budget, plan)
    labels = [*history.hashes[:j], ZERO]
    if mixed:
        candidates = {'snapshot_union':(literals,edges),
                      'all_parent_words':(set(),{i for i,(a,b) in enumerate(pairs) if min(a,b) < j})}
        trials = {}
        winner = None
        for name,(ls,es) in candidates.items():
            l,e,touched = prune_mixed(history,ls,es,budget)
            admitted = [*(pairs[v] for v in sorted(e)), *((v,j) for v in sorted(l))]
            reps = factor(admitted,j)
            initial_rank = j+1-len(set(reps))
            reps,component_updates = prune_components(history,reps,budget)
            rank = j+1-len(set(reps))
            trials[name] = dict(literals=len(l),edges=len(e),rank=rank,touched=touched,
                                initial_rank=initial_rank,component_updates=component_updates)
            if winner is None or rank < winner[0]:
                winner = rank,l,e,reps
                chosen = name
        _,literals,edges,reps = winner
        evidence = dict(candidates=trials,chosen=chosen)
        held = bytearray(i != reps[i] for i in range(j))
        ops = bytearray(int(reps[i] == j) | 2*int(reps[min(a,j)] == reps[min(b,j)])
                        for i,(a,b) in enumerate(pairs))
        words = b''.join(xor(labels[i], labels[reps[i]]) for i in range(j) if held[i])
    else:
        held = bytearray(i in literals for i in range(j))
        ops = bytearray(held)
        words = b''.join(labels[i] for i in range(j) if held[i])
    r, q = bounds(pairs, ops)
    costs = [q[u] if 0 <= u < j else 0 for u in roots]
    require(max(costs, default=0) <= budget, 'an older release exceeds its promised SHA work')
    sections = {'hold': _rank(held), 'words': (words, [])}
    if mixed:
        sections['policy'] = _packed(ops,3)
    with NamedTemporaryFile(dir=path.parent, prefix='.'+path.name+'.', delete=False) as handle:
        temp = Path(handle.name)
    try:
        disk = _write(temp,MAGIC,[history.identity,j,budget,mixed],sections)
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)
    return dict(bytes=sum(disk.values()), sections=disk, words=len(words)//32, admitted_literals=len(literals),
                admitted_edges=len(edges), largest_single=max(costs,default=0), root_worst=costs,
                individually_optimal_words=plan.root_words, root_fresh=plan.root_work, distinct_shapes=plan.shapes,
                nondominated_states=plan.states, traced_states=plan.traced, controls=evidence)


class Cache:
    def __init__(self, file, identity):
        self.table = _Sections(file, (MAGIC,), mapped=True, meter=False)
        catalog, self.j, self.budget, self.mixed = self.table.config
        if catalog != identity:
            self.table.close()
            raise ValueError('bounded cache for another original history')

    def close(self):
        self.table.close()

    def policy(self, v):
        if self.mixed:
            return self.table.number('policy',v)
        return int(self.literal_position(v) is not None)

    def literal_position(self, v):
        has, pos = present(self.table,'hold',v)
        return pos-1 if has else None

    def word(self, i):
        if i >= self.j:
            return ZERO
        has, pos = present(self.table,'hold',i)
        return self.table.digest('words',pos-1) if has else ZERO

    def edge(self, a, b):
        if a >= self.j:
            return self.word(b)
        if b >= self.j:
            return self.word(a)
        return xor(self.word(a),self.word(b))
