"""Build and read costs of independently proved ARclaim1 intervals on actual normalized frames."""

from collections import Counter
from dataclasses import dataclass
from itertools import accumulate


def blocks(length):
    return (length + 72) // 64


@dataclass(frozen=True, slots=True)
class Frame:
    """One (route, positive occurrence count) pair per original normalized group."""
    groups: tuple

    def __post_init__(self):
        if any(type(n) is not int or n <= 0 for _, n in self.groups):
            raise ValueError("nonpositive original group")
        if len({key for key, _ in self.groups}) != len(self.groups):
            raise ValueError("duplicate key in original group list")


def prefix(values):
    return tuple(accumulate(values, initial=0))


class Occurrences:
    """Prefix-persistent counts and frame-number sums indexed by the previous frame."""

    def __init__(self, count):
        self.capacity = 1 << count.bit_length()
        self.roots = [0]
        self.left, self.right, self.count, self.total = [0], [0], [0], [0]
        self.points = 0

    def insert(self, node, width, target, n, weight):
        lhs, rhs = self.left[node], self.right[node]
        if width > 1:
            half = width // 2
            if target < half:
                lhs = self.insert(lhs, half, target, n, weight)
            else:
                rhs = self.insert(rhs, half, target - half, n, weight)
        self.left.append(lhs)
        self.right.append(rhs)
        self.count.append(self.count[node] + n)
        self.total.append(self.total[node] + weight)
        return len(self.count) - 1

    def append(self, previous, frame):
        root = self.roots[-1]
        for p, n in previous.items():
            root = self.insert(root, self.capacity, p, n, n * frame)
        self.roots.append(root)
        self.points += len(previous)

    def query(self, a, b):
        x, y = self.roots[a], self.roots[b]
        n = total = 0
        stop, width = a + 1, self.capacity
        while stop < width:
            half = width // 2
            if stop <= half:
                x, y = self.left[x], self.left[y]
            else:
                lx, ly = self.left[x], self.left[y]
                n += self.count[ly] - self.count[lx]
                total += self.total[ly] - self.total[lx]
                x, y = self.right[x], self.right[y]
                stop -= half
            width = half
        return n + self.count[y] - self.count[x], total + self.total[y] - self.total[x]


class Tariff:
    """Intervals (a,b] index original frames 1..E. The raw forest digest is range input."""

    def __init__(self, frames):
        self.epochs = len(frames)
        self.occ = Occurrences(self.epochs)
        self.nxt = [self.epochs + 1] * (self.epochs + 1)
        group_counts, row_bytes, names = [], [], []
        known = {}
        for i, frame in enumerate(frames, 1):
            prev = Counter()
            size = 0
            for k, n in frame.groups:
                prev[known.get(k, 0)] += 1
                known[k] = i
                size += 73 if n == 1 else 89
            self.occ.append(prev, i)
            group_counts.append(len(frame.groups))
            row_bytes.append(size)
            names.append(blocks(size + 12))
        for a in reversed(range(self.epochs)):
            self.nxt[a] = a + 1 if group_counts[a] else self.nxt[a + 1]
        self.groups = prefix(group_counts)
        self.wire = prefix(row_bytes)
        self.names = prefix(names)
        self.distinct = len(known)
        self.fixed = prefix(3 * g + l + 3 for g, l in zip(group_counts, names, strict=True))
        self.cum = prefix(self.fixed[1:])

    def interval(self, a, b):
        if not 0 <= a < b <= self.epochs:
            raise ValueError("invalid nonempty original-frame interval")
        d, _ = self.occ.query(a, b)
        return self.fixed[b] - self.fixed[a] + 3*d - 4 + 6*(d == 0) + (a == 0)

    def star(self, a, b):
        """Sum over all interval prices (a,v], for a<v<=b."""
        if not 0 <= a <= b <= self.epochs:
            raise ValueError("invalid star of source intervals")
        if a == b:
            return 0
        n = b - a
        d, times = self.occ.query(a, b)
        empty = min(b, self.nxt[a] - 1) - a
        return (self.cum[b] - self.cum[a] - n*self.fixed[a] + 3*((b+1)*d-times)
                + n*(-4+(a == 0)) + 6*empty)

    def edge(self, a, b):
        cost = self.interval(a, b)
        g = self.groups[b] - self.groups[a]
        d, _ = self.occ.query(a, b)
        metrics = dict(posting_joins=3*(g-d), key_entries=2*d, key_forks=4*max(0,d-1),
                       empty_directories=2*(d == 0), frame_genesis=int(a == 0),
                       group_lists=self.names[b]-self.names[a], frame_chains=3*(b-a))
        assert sum(metrics.values()) == cost
        return dict(**metrics, blocks=cost, groups=g, distinct=d, frames=b-a,
                    input_bytes=88+40*(b-a)+self.wire[b]-self.wire[a], journal_bytes=200)


@dataclass(frozen=True, slots=True)
class Plan:
    parents: tuple
    cost: int

    def depths(self):
        depth = [0]
        for t, parent in enumerate(self.parents, 1):
            if not 0 <= parent < t:
                raise ValueError("invalid chronological parent")
            depth.append(depth[parent] + 1)
        return tuple(depth[1:])


def as_weights(tariff, weights):
    q = (0,) * tariff.epochs if weights is None else tuple(weights)
    if len(q) != tariff.epochs or any(type(v) is not int or v < 0 for v in q):
        raise ValueError("expected one nonnegative integral endpoint weight per original frame")
    return q


def price(tariff, parents, weights=None):
    if len(parents) != tariff.epochs:
        raise ValueError("incomplete publication plan")
    depths = Plan(tuple(parents), 0).depths()
    q = as_weights(tariff, weights)
    return sum(tariff.interval(a, b) + q[b-1]*depths[b-1] for b,a in enumerate(parents,1))


def _table(tariff):
    n=tariff.epochs
    rows=[[0]*(n+1) for _ in range(n+1)]
    for a in range(n):
        for b in range(a+1,n+1):
            rows[a][b]=tariff.interval(a,b)
    return rows


def _solve_level(edges,q,previous):
    n=len(edges)-1
    opt=[[0]*(n+1) for _ in range(n+1)]
    split=[[0]*(n+1) for _ in range(n+1)]
    # Without a depth cap, all right subproblems are strictly shorter and already known.
    right=opt if previous is None else previous
    for a in reversed(range(n)):
        start=[0]*(n+1)
        for j in range(a+1,n+1):
            # Q(j) is common to all alternatives; every chosen range covers endpoints s..j.
            start[j]=opt[a][j-1]+edges[a][j]-q[j-1]
            best,arg=start[j],j
            for s in range(a+1,j):
                cand=start[s]+right[s][j]
                if cand<best or (cand==best and s<arg):
                    best,arg=cand,s
            opt[a][j],split[a][j]=best+q[j],arg
    return opt,split


def _recover(decisions,level,n):
    parents=[-1]*n
    todo=[(level,0,n)]
    while todo:
        d,a,j=todo.pop()
        if a==j:
            continue
        if d==1:
            parents[a:j]=[a]*(j-a)
        else:
            s=decisions[d][a][j]
            parents[s-1]=a
            todo.extend(((d,a,s-1),(None if d is None else d-1,s,j)))
    return tuple(parents)


def bounded(tariff, levels, weights=None):
    """Exact all-level DP with O(J E^3) arithmetic and O(J E^2) reconstruction storage."""
    if type(levels) is not int or levels < 1:
        raise ValueError("positive permitted width required")
    n=tariff.epochs
    weights=as_weights(tariff,weights)
    q=prefix(weights)
    edges=_table(tariff)
    prev=[[0]*(n+1) for _ in range(n+1)]
    for a in range(n):
        for j in range(a+1,n+1):
            prev[a][j]=prev[a][j-1]+edges[a][j]+weights[j-1]
    result={1:Plan((0,)*n,prev[0][n])}
    decisions={}
    for level in range(2,levels+1):
        prev,decisions[level]=_solve_level(edges,q,prev)
        parents=_recover(decisions,level,n)
        plan=Plan(parents,prev[0][n])
        assert price(tariff,parents,weights)==plan.cost and max(plan.depths(),default=0)<=level
        result[level]=plan
    return result


def unlimited(tariff, weights=None):
    """With no depth cap, a single chronological DP is sufficient for arbitrary read weights."""
    q=prefix(as_weights(tariff,weights))
    opt,split=_solve_level(_table(tariff),q,None)
    p=_recover({None:split},None,tariff.epochs)
    result=Plan(p,opt[0][-1])
    assert result.cost==price(tariff,p,weights)
    return result
