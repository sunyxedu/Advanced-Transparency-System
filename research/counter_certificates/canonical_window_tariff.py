"""Native literal tradeoffs for arbitrary-offset canonical content references."""

from hashlib import sha256
from struct import pack, unpack_from

from nested_postings import Ref, join
from packed_digit_runs import require


def power(v):
    return v > 0 and v & (v-1) == 0


def input_stamp(leaves):
    state = sha256(b'NPpool01'+pack('>Q',len(leaves)))
    for row in leaves:
        state.update(row.encode())
    return state.digest()


def schedule(n, d, g):
    h = n.bit_length()-1
    low = min(n,(1 << d)-1)
    selected = {j for j in range(1,h+1) if (1 << j) <= low or (j >= d and (j-d)%g == 0)}
    price = max(0,low-1)*(n+1)-max(0,low*(low+1)//2-1)
    price += sum(n-(1 << j)+1 for j in selected if (1 << j) > low)
    weights = []
    recent = 0
    for j in range(h+1):
        if j in selected:
            recent = j
        weights.append(1 << (j-recent))
    def cost(m):
        if m <= low:
            return 0
        return int(bool(m & ((1 << d)-1)))-1 + sum(weights[j] for j in range(d,h+1) if m >> j & 1)
    # The objective is monotone in bit inclusion. Try n and each first differing high bit.
    candidates = [n]+[((n >> (j+1)) << (j+1))+(1 << j)-1 for j in range(h+1) if n >> j & 1]
    worst = max(candidates,key=cost)
    return price,cost(worst),worst,low,selected


def select(n, budget):
    require(n > 0 and budget >= 0, 'invalid native range cache budget')
    candidates = []
    h = n.bit_length()
    for d in range(h+1):
        for g in range(1,h+2):
            price,worst,m,_,_ = schedule(n,d,g)
            if worst <= budget:
                candidates.append((price,worst,d,g,m))
    return min(candidates)


def power_lower(n, budget):
    """Sum mass-coverage bounds on disjoint bands of native power lengths."""
    best = [0]*n.bit_length()
    for j in range(1,len(best)):
        w = 1 << j
        best[j] = best[j-1]
        for k in range(1,j+1):
            mass = max(0,w-(budget+1)*(1 << (k-1)))
            words = ((n-w+1)*mass+w-1)//w
            best[j] = max(best[j],best[k-1]+words)
    return best[-1]


def ragged_lower(n, budget):
    """Exact optimum for right spines after giving every power cell free, independently per end."""
    children = [[] for _ in range(n+1)]
    pending = [None]*(n+1)
    selected = total = 0
    for size in range(1,n+1):
        v = size
        if not power(v):
            children[v-(1 << (v.bit_length()-1))].append(v)
        while not power(v):
            depth = max((pending[u]+1 for u in children[v] if pending[u] >= 0),default=0)
            new = -1 if depth >= budget else depth
            if new == pending[v]:
                break
            selected += int(new == -1)-int(pending[v] == -1)
            pending[v] = new
            v -= 1 << (v.bit_length()-1)
        total += selected
    return total


class NativeCache:
    def __init__(self, wire, trusted_file_hash, scope, leaves):
        require(sha256(wire).digest() == trusted_file_hash and wire[:8] == b'NPshift2' and wire[18:50] == scope,
                'invalid locally enrolled native result cache')
        self.n,self.d,self.g = unpack_from('>QBB',wire,8)
        require(self.n == len(leaves) and self.g > 0 and self.d <= self.n.bit_length(),'invalid cache extent')
        self.leaves,self.wire = leaves,wire
        price,_,_,low,sel = schedule(self.n,self.d,self.g)
        require(len(wire) == 82+32*price and wire[50:82] == input_stamp(leaves),
                'different native range cache or input relation')
        self.rows = {}
        at = 82
        for m in sorted(set(range(2,low+1))|{1 << j for j in sel}):
            self.rows[m] = at
            at += 32*(self.n-m+1)

    def read(self, a, b):
        require(0 <= a <= b <= self.n, 'invalid original posting range')
        joins = 0
        def visit(i,m):
            nonlocal joins
            if not m:
                return None
            if m == 1:
                return self.leaves[i]
            if m in self.rows:
                at = self.rows[m]+32*i
                return Ref(self.leaves[i].first,self.leaves[i+m-1].last,m,self.wire[at:at+32])
            w = 1 << ((m-1).bit_length()-1)
            joins += 1
            return join(visit(i,w),visit(i+w,m-w))
        value = visit(a,b-a)
        return value,joins


def build(leaves, scope, d, g):
    n = len(leaves)
    require(n and len(scope) == 32 and 0 <= d <= n.bit_length() and g > 0
            and all(r.count == 1 for r in leaves) and all(a.last < b.first for a,b in zip(leaves,leaves[1:])),
            'invalid certified occurrence sequence')
    price,_,_,low,selected = schedule(n,d,g)
    rows, joins = {},0
    prev = leaves
    for j in range(1,max(selected,default=0)+1):
        w = 1 << j
        curr = [join(prev[i],prev[i+w//2]) for i in range(n-w+1)]
        joins += len(curr)
        if j in selected:
            rows[w] = b''.join(x.root for x in curr)
        prev = curr
    def known(i,m):
        if m == 1:
            return leaves[i]
        return Ref(leaves[i].first,leaves[i+m-1].last,m,rows[m][32*i:32*(i+1)])
    for m in range(3,low+1):
        if not power(m):
            w = 1 << (m.bit_length()-1)
            rows[m] = b''.join(join(known(i,w),known(i+w,m-w)).root for i in range(n-m+1))
            joins += n-m+1
    data = b'NPshift2'+pack('>QBB',n,d,g)+scope+input_stamp(leaves)+b''.join(rows[m] for m in sorted(rows))
    require(len(data) == 82+32*price,'wrong charged shifts')
    return data,joins
