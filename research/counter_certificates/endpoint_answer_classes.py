"""Online source-scoped identities for equal occurrence windows across names and issuance dates."""

from bisect import bisect_left
from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class AnswerClass:
    scope: bytes
    end_position: int
    length: int
    order_rank: int


class Row:
    def __init__(self, ordered, lexical, shared, lengths):
        g = len(ordered)
        self.lexical = tuple(lexical)
        ranks = {k:i for i,k in enumerate(lexical)}
        self.from_lexical = [0]*g
        for i,k in enumerate(ordered):
            self.from_lexical[ranks[k]] = i
        self.lengths = lengths
        width = 1 << (g-1).bit_length()
        self.width = width
        self.shared = [float('inf')]*(2*width)
        self.shared[width:width+g] = shared
        for i in reversed(range(1,width)):
            self.shared[i] = min(self.shared[2*i],self.shared[2*i+1])

    def nodes(self, a, b):
        low,high = [],[]
        a,b = a+self.width,b+self.width
        while a < b:
            if a&1:
                low.append(a)
                a += 1
            if b&1:
                b -= 1
                high.append(b)
            a //= 2
            b //= 2
        return [*low,*reversed(high)]

    def rank(self, key):
        i = bisect_left(self.lexical,key)
        require(i < len(self.lexical) and self.lexical[i] == key,'name has no occurrence at this authenticated endpoint')
        return self.from_lexical[i]

    def common(self, x, y):
        if x == y:
            return self.lengths[x]
        a,b = sorted((x,y))
        return min(self.shared[v] for v in self.nodes(a+1,b+1))

    def first_of_class(self, rank, n):
        for v in reversed(self.nodes(0,rank+1)):
            if self.shared[v] >= n:
                continue
            while v < self.width:
                preferred = v*2+1
                v = preferred if self.shared[preferred] < n else preferred^1
            return v-self.width
        raise ValueError('missing start of authenticated endpoint class')

    def class_for(self, key, length):
        k = self.rank(key)
        require(1 <= length <= self.lengths[k],'unsupported occurrence count')
        if length == 1:
            return 0
        return self.first_of_class(k,length)

    def groups(self):
        for i,n in enumerate(self.lengths):
            first = max(0,self.shared[self.width+i])+1
            if first <= n:
                yield i,first,n


class EndpointClasses:
    def __init__(self, scope):
        require(type(scope) is bytes and len(scope) == 32,'missing registered source lineage')
        self.scope = scope
        self.names = {}
        self.last = {}
        self.rows = {}
        self.position = -1

    def append(self, position, keys):
        require(type(position) is int and position > self.position and position < 1 << 64,
                'nonchronological original row')
        names = set(keys)
        require(all(type(k) is bytes for k in names), 'invalid normalized original name')
        lexical = sorted(self.names.setdefault(k,k) for k in names)
        if not lexical:
            self.position = position
            return
        def previous(k):
            return self.last.get(k,(-1,0,0))
        ordered = sorted(lexical,key=lambda k:previous(k)[:2])
        shared = [-1]
        lengths = [previous(k)[2]+1 for k in ordered]
        for x,y in zip(ordered,ordered[1:]):
            a,i,_ = previous(x)
            b,j,_ = previous(y)
            common = self.rows[a].common(i,j) if a == b and a >= 0 else 0
            shared.append(1+common)
        row = Row(ordered,lexical,shared,lengths)
        self.rows[position] = row
        for r,k in enumerate(ordered):
            self.last[k] = position,r,lengths[r]
        self.position = position

    def answer(self, key, end_position, length):
        require(type(length) is int and length >= 0,'invalid answer extent')
        if not length:
            return None
        require(end_position in self.rows,'unknown authenticated operation endpoint')
        return AnswerClass(self.scope,end_position,length,self.rows[end_position].class_for(key,length))

    def answers(self, batch):
        return tuple(self.answer(k,batch.columns[k][b-1] if a < b else None,b-a) for k,a,b in batch.spans)

    def census(self):
        changes = {}
        count = descriptors = 0
        for row in self.rows.values():
            for _,a,b in row.groups():
                changes[a] = changes.get(a,0)+1
                changes[b+1] = changes.get(b+1,0)-1
                count += b-a+1
                descriptors += 1
        maximum = max(changes,default=1)-1
        total = 0
        histogram = []
        for m in range(1,maximum+1):
            total += changes.get(m,0)
            histogram.append(total)
        require(count == sum(histogram),'incorrect exact nonempty output census')
        return count,descriptors,histogram
