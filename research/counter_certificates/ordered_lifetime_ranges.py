"""Construct ordered historical lifetime words using the Alon–Schieber semigroup range tables."""

from functools import lru_cache


@lru_cache(maxsize=512)
def inverse_row(level, n):
    if level == 1:
        return (n-1).bit_length()
    steps = 0
    while n > 1:
        n = inverse_row(level-1, n)
        steps += 1
    return steps


class Minimum:
    """One-word monotonic stacks within chunks and a sparse table between chunks."""
    def __init__(self, values):
        self.values = values
        self.width = max(1,len(values).bit_length())
        self.masks = []
        minima = []
        for base in range(0,len(values),self.width):
            stack = []
            mask = 0
            for j in range(base,min(base+self.width,len(values))):
                while stack and values[stack[-1]] >= values[j]:
                    mask ^= 1 << (stack.pop()-base)
                stack.append(j)
                mask |= 1 << (j-base)
                self.masks.append(mask)
            minima.append(stack[0])
        self.levels = [minima]
        k = 1
        while 2*k <= len(minima):
            prev = self.levels[-1]
            self.levels.append([self.better(prev[i],prev[i+k]) for i in range(len(minima)-2*k+1)])
            k *= 2

    def better(self, i, j):
        return i if self.values[i] <= self.values[j] else j

    def within(self, i, j):
        base = j - j % self.width
        bits = self.masks[j] & (-1 << (i-base))
        return base + (bits & -bits).bit_length()-1

    def find(self, i, j):
        left,right = i//self.width,j//self.width
        if left == right:
            return self.within(i,j)
        a = self.within(i,(left+1)*self.width-1)
        b = self.within(right*self.width,j)
        best = self.better(a,b)
        middle = right-left-1
        if middle:
            level = middle.bit_length()-1
            row = self.levels[level]
            best = self.better(best,self.better(row[left+1],row[right-(1<<level)]))
        return best


class Factors:
    def __init__(self, f, items, level):
        self.items = items
        depths = [0]*(len(items)-1)
        self.regions = [None]*len(depths)

        def prepare(lo, hi, depth):
            length = hi-lo
            if length < 2:
                return
            unit = (length+1)//2 if level == 1 else max(1,inverse_row(level-1,length))
            prefix, suffix, complete = [], [], []
            for begin in range(lo,hi,unit):
                group = items[begin:min(begin+unit,hi)]
                first = f.prefixes(group)
                prefix.extend(first)
                suffix.extend(f.prefixes(group,True))
                complete.append(first[-1])
                prepare(begin,begin+len(group),depth+1)
            central = Factors(f,complete,level-1) if level>1 and len(complete)>2 else None
            region = lo,unit,prefix,suffix,central
            for begin in range(lo+unit,hi,unit):
                depths[begin-1] = depth
                self.regions[begin-1] = region

        prepare(0,len(items),0)
        self.minima = Minimum(depths)

    def get(self, a, b, target):
        if b == a+1:
            target.append(self.items[a])
            return
        lo, unit, prefix, suffix, central = self.regions[self.minima.find(a,b-2)]
        left,right = (a-lo)//unit,(b-1-lo)//unit
        target.append(suffix[a-lo])
        if left+1 < right:
            central.get(left+1,right,target)
        target.append(prefix[b-1-lo])


class Micro:
    def __init__(self, f, items):
        width = 1 << (len(items)-1).bit_length()
        self.width = width
        self.nodes = [None] * (2*width)
        self.nodes[width:width+len(items)] = items
        for i in reversed(range(1,width)):
            a,b = self.nodes[2*i:2*i+2]
            self.nodes[i] = b if a is None else a if b is None else f.merge(a,b)

    def get(self, a, b):
        left,right = a+self.width,b+self.width
        first,last = [],[]
        while left < right:
            if left & 1:
                first.append(self.nodes[left])
                left += 1
            if right & 1:
                right -= 1
                last.append(self.nodes[right])
            left //= 2
            right //= 2
        return first + last[::-1]


def compile_ranges(f, requests):
    if not requests:
        return {}
    density = max(1,len(requests)//f.n)
    level = 1
    while inverse_row(level,f.n) > level*density:
        level += 1
    unit = 2 * level**2
    prefix,suffix,complete,micros = [],[],[],[]
    for begin in range(0,f.n,unit):
        items = list(range(begin,min(begin+unit,f.n)))
        first = f.prefixes(items)
        prefix.extend(first)
        suffix.extend(f.prefixes(items,True))
        complete.append(first[-1])
        micros.append(Micro(f,items))
    whole = Factors(f,complete,level)
    outputs = {}
    # Canonical lexicographic order independently of set traversal or machine hash seeds.
    by_end = [[] for _ in range(f.n+1)]
    by_start = [[] for _ in range(f.n)]
    for a,b in requests:
        by_end[b].append(a)
    for b,starts in enumerate(by_end):
        for a in starts:
            by_start[a].append(b)
    for a,b in ((a,b) for a,stops in enumerate(by_start) for b in stops):
        left,right = a//unit,(b-1)//unit
        if left == right:
            pieces = micros[left].get(a-left*unit,b-left*unit)
        else:
            pieces = [suffix[a]]
            if left+1 < right:
                whole.get(left+1,right,pieces)
            pieces.append(prefix[b-1])
        outputs[a,b] = f.fold(pieces)
    return outputs
