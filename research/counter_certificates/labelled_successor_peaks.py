"""Actual-label optimum for historic nonperfect digests and the wide-window ragged snapshot bound."""

from bisect import bisect_left, bisect_right
from functools import lru_cache

from historical_successor_peaks import Schedule, schedule
from single_successor_index import point_sections


def single_point_words(n, pos, joins):
    """One native proof with free point values. Storing the largest sibling first gives maximum work saved."""
    work = sorted((width-1 for _,width,_ in point_sections(n,pos)),reverse=True)
    outstanding = sum(work)
    for stored, saving in enumerate(work):
        if outstanding <= joins:
            return stored
        outstanding -= saving
    return len(work)


def wide_window(n, extra, joins):
    if n<0 or joins<0 or extra<0 or 2*(extra+1)<=n:
        raise ValueError('the wide-window bound requires fewer than two disjoint guard blocks')
    if extra>=n:
        return 0,0
    state = schedule(n,extra,joins)
    choices = sorted(((single_point_words(n,a,joins),width) for a,width in zip(state.starts,state.widths)),reverse=True)
    needed = extra+1
    for cost,width in choices:
        if needed <= width:
            return cost,2*cost
        needed -= width
    raise AssertionError('insufficient native position multiplicity')


def hitting_set(groups, width):
    """Exact minimum-cardinality site mask, with a sparse search for long near-perfect binary expansions."""
    groups = sorted(set(groups),key=lambda g:(g.bit_count(),g))
    if not groups:
        return 0
    if width <= 19:
        size = 1 << width
        bad = bytearray(size)
        for mask in groups:
            bad[mask] = 1
        for j in range(width):
            step = 1 << j
            for start in range(0,size,2*step):
                for i in range(start,start+step):
                    bad[i+step] |= bad[i]
        all_bits = size-1
        return min((m for m in range(size) if not bad[all_bits^m]),key=int.bit_count)

    @lru_cache(None)
    def search(remaining):
        if not remaining:
            return 0
        options = remaining[0]
        best = None
        while options:
            bit = options & -options
            candidate = bit | search(tuple(g for g in remaining if not g & bit))
            if best is None or candidate.bit_count() < best.bit_count():
                best = candidate
            options -= bit
        return best

    return search(tuple(groups))


class LabelledCalendar:
    def __init__(self, index):
        # A nonempty window cannot end at or before raw zero. Its ordinal-zero hit can still be returned.
        self.chronology = [tuple(index.occ_id[k,p] for p in ps if p>0) for k,ps in index.by_key.items()]

    def plan(self,n,extra,joins):
        generic = schedule(n,extra,joins)
        highest = max(generic.depths,default=0)
        bits = max(0,highest-joins)
        if not bits:
            return generic
        groups = set()
        ends = [a+w for a,w in zip(generic.starts,generic.widths)]
        for positions in self.chronology:
            f = bisect_left(positions,n)
            if f <= extra:
                continue
            occupied = []
            prior = 0
            occupied_depths = 0
            for end,depth in zip(ends,generic.depths):
                at = bisect_left(positions,end,prior,f)
                if at>prior:
                    occupied.append((at-prior,depth))
                    occupied_depths |= 1 << depth
                prior = at
            first = mass = 0
            for count,lowest in occupied:
                mass += count
                if mass <= extra:
                    continue
                while mass-occupied[first][0] > extra:
                    mass -= occupied[first][0]
                    first += 1
                if lowest>joins:
                    highest_in_window = occupied[first][1]
                    band = ((1<<(highest_in_window-lowest+1))-1)<<lowest
                    groups.add((occupied_depths & band)>>(joins+1))
        # A retained suffix s also licenses the next 'joins' larger depths. Shift the set
        # of acceptable depths toward their admissible site starts before the transversal.
        site_groups = set()
        for options in groups:
            length = 1
            while length < joins+1:
                step = min(length,joins+1-length)
                options |= options >> step
                length += step
            site_groups.add(options)
        selected = hitting_set(site_groups,bits)
        sites = tuple(i+joins+1 for i in range(bits) if selected & (1<<i))
        def covered(d):
            j = bisect_right(sites,d)
            return d - (sites[j-1] if j else 0) <= joins
        return Schedule(generic.widths,generic.starts,generic.depths,sites,tuple(map(covered,generic.depths)))


class PackedSites:
    """Persist just the old native suffix choices independently of provider labels; durations come from the calendar."""
    def __init__(self,dates,data):
        self.offsets = {}
        at = 0
        for n in sorted(set(dates)):
            width = max(0,n.bit_count()-2)
            self.offsets[n] = at,width
            at += width
        if type(data) is not bytes or len(data)!=(at+7)//8 or (at%8 and data[-1]>>(at%8)):
            raise ValueError('invalid historical site bitmap')
        self.data = data

    @classmethod
    def encode(cls,dates,extra,joins,planner):
        dates = sorted(set(dates))
        total = sum(max(0,n.bit_count()-2) for n in dates)
        data = bytearray((total+7)//8)
        at = 0
        for n in dates:
            width = max(0,n.bit_count()-2)
            for depth in planner(n,extra,joins).sites:
                if not 1<=depth<=width:
                    raise ValueError('nonexistent native suffix')
                bit = at+depth-1
                data[bit//8] |= 1<<(bit%8)
            at += width
        return cls(dates,bytes(data))

    def plan(self,n,extra,joins):
        at,width = self.offsets[n]
        sites = tuple(j+1 for j in range(width) if self.data[(at+j)//8] & (1<<((at+j)%8)))
        base = schedule(n,extra,joins)
        def covered(d):
            j = bisect_right(sites,d)
            return d-(sites[j-1] if j else 0)<=joins
        return Schedule(base.widths,base.starts,base.depths,sites,tuple(map(covered,base.depths)))


class LiveLabelledCalendar(LabelledCalendar):
    """The same peak masks can be planned at issuance from chronological rows received so far."""
    def __init__(self):
        self.positions = {}
        self.chronology = self.positions.values()
        self.count = 0
        self.last = None

    def append(self,raw_position,key):
        if raw_position<0 or (self.last is not None and self.last >= (raw_position,key)):
            raise ValueError('out-of-order normalized original occurrence')
        self.last = raw_position,key
        if raw_position:
            self.positions.setdefault(key,[]).append(self.count)
        self.count += 1

    def plan(self,n,extra,joins):
        if n>self.count:
            raise ValueError('historical source not yet available')
        return super().plan(n,extra,joins)
