"""Keep complete-block history once and rebuild sparse microblocks when opening an issued root."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash
import external_prefix_caps as wire
from lifetime_transpose import EMPTY, History, Ref, birth_leaf, join, word
from ordered_lifetime_ranges import InverseRows
from packed_digit_runs import require
from rank_page_cover import Directory


def paired(left, right):
    if left.count and right.count:
        return join(left,right)
    return left if left.count else right


def micro_width(dates,versions,adaptive):
    logstar = max(1,InverseRows(dates).value(2,dates))
    total = dates+versions
    return max(1,(dates*logstar+total-1)//total) if adaptive else max(2,logstar)


def dense_cutoff(dates):
    return dates * max(1,InverseRows(dates).value(2,dates))


def split_parts(n, width, lives):
    blocks = (n+width-1)//width
    interior = [[] for _ in range(blocks)]
    macro = []
    for a,b,key,head in lives:
        first, last = a//width, (b-1)//width
        start_whole = (a+width-1)//width
        stop_whole = blocks if b == n else b//width
        if start_whole < stop_whole:
            macro.append((start_whole,stop_whole,key,head))
        for i in (first,) if first == last else (first,last):
            if start_whole <= i < stop_whole:
                continue
            lo = i*width
            interior[i].append((max(a,lo)-lo,min(b,lo+width)-lo,key,head))
    return macro,interior


def ref_of(encoded):
    require(type(encoded) is bytes and len(encoded)==40,'invalid native reference')
    return Ref(int.from_bytes(encoded[:8],'big'),encoded[8:])


class Full:
    def __init__(self, value, *, generated=False):
        nodes, self.rules, entries, self.current = value
        self.nodes = nodes
        self.by = dict(entries)
        require(len(entries)==len(self.by) and all(type(i) is int and 0<=i<len(nodes) for i in self.current),
                'invalid date root or duplicate key')
        if not generated:
            self.validate()
        self.roots = tuple(ref_of(nodes[i][0]) for i in self.current)

    def validate(self):
        nodes = self.nodes
        require(nodes and nodes[0]==[EMPTY.wire()],'wrong empty native term')
        for i,node in enumerate(nodes[1:],1):
            require(len(node)==3,'invalid native node arity')
            encoded,a,b = node
            ref = ref_of(encoded)
            if type(a) is int:
                require(type(b) is int and 0<a<i and 0<b<i,'cyclic native archive')
                require(ref.count==ref_of(nodes[a][0]).count+ref_of(nodes[b][0]).count,'incorrect native extent')
            else:
                require(ref.count==1 and word(a) and word(b),'malformed native leaf')
        for v,rule in enumerate(self.rules):
            if rule:
                require(len(rule)==5 and all(type(x) is int for x in rule)
                        and 0<rule[0] and 0<=rule[1]<v and 0<=rule[2]<v
                        and min(rule[3:])>=0,'invalid temporal routing rule')

    @staticmethod
    def freeze(history):
        native = history.native
        nodes = []
        for i,ref in enumerate(native.refs):
            children = native.children[i]
            fields = children if children else native.objects.get(i, ())
            nodes.append([ref.wire(), *fields])
        rules = []
        forward = history.forward
        # Dead precomputation nodes never receive offsets from actual temporal incidence.
        for v,children in enumerate(forward.children):
            if not children or (v,children[0]) not in history.edge:
                rules.append([])
                continue
            a,b = children
            rules.append([forward.high[a],a,b,history.edge[v,a],history.edge[v,b]])
        entries = []
        for key, versions in history.by.items():
            entries.append([key,[[a,b,history.entry[i],history.offset[i]] for a,b,i in versions]])
        return [nodes,rules,entries,history.current]

    def open(self, t, key):
        row = self.by.get(key,())
        j = bisect_right(row,t,key=lambda v:v[0])-1
        if j<0 or t>=row[j][1]:
            return None
        _,_,v,rank = row[j]
        while self.rules[v]:
            cut,a,b,left,right = self.rules[v]
            if t < cut:
                v,rank = a,rank+left
            else:
                v,rank = b,rank+right
        i = self.current[t]
        path = []
        while type(self.nodes[i][1]) is int:
            _,a,b = self.nodes[i]
            left = ref_of(self.nodes[a][0])
            if rank < left.count:
                path.append((False,ref_of(self.nodes[b][0])))
                i = a
            else:
                path.append((True,left))
                rank -= left.count
                i = b
        _,actual,head = self.nodes[i]
        require(actual==key,'wrong archived version ordinal')
        return key,head,tuple(reversed(path))


@dataclass(slots=True)
class Microblock:
    dates: int
    retained: Full | None
    pieces: tuple | list
    roots: tuple

    def open(self, t, key):
        if self.retained is not None:
            return self.retained.open(t,key)
        if not self.pieces:
            return None
        rebuilt = History(self.dates,self.pieces,method='alon',build_births=False,allow_gaps=True)
        require(rebuilt.roots[t]==self.roots[t],'reconstructed a different historical microblock')
        return rebuilt.open(t,key)


class LinearHistory:
    birth_open = History.birth_open

    def __init__(self, n, lifetimes, *, density_aware=False):
        require(type(n) is int and 0<n<1<<64,'invalid history extent')
        lifetimes = tuple(lifetimes)
        self.width = micro_width(n,len(lifetimes),density_aware)
        if self.width == 1:
            self.macro = History(n,lifetimes,method='four')
            self.roots = self.macro.roots
            self.keys,self.by,self.births = self.macro.keys,self.macro.by,self.macro.births
            self.blocks = []
            self.joins = len(self.macro.native.pairs)
            self._archive = None
            return
        self.by = defaultdict(list)
        for a,b,k,head in lifetimes:
            require(0<=a<b<=n and word(k) and word(head),'invalid original lifetime')
            self.by[k].append((a,b))
        for row in self.by.values():
            row.sort()
            require(row[-1][1]==n and all(x[1]==y[0] for x,y in zip(row,row[1:])),
                    'missing or overlapping current key')
        births = sorted((k,row[0][0]) for k,row in self.by.items())
        whole,pieces = split_parts(n,self.width,lifetimes)
        blocks = len(pieces)
        macro = History(blocks,whole,method='four',build_births=False,allow_gaps=True)
        self.joins = len(macro.native.pairs)
        macro_data = Full.freeze(macro)
        self.macro = Full(macro_data,generated=True)
        self.blocks = []
        archive = []
        self.roots = []
        for i,rows in enumerate(pieces):
            size = min(self.width,n-i*self.width)
            # Use actual local date count even at the ragged final boundary.
            dense = len(rows) >= dense_cutoff(size)
            method = 'four' if dense else 'alon'
            local = History(size,rows,method=method,build_births=False,allow_gaps=True)
            self.joins += len(local.native.pairs)
            kept = Full.freeze(local) if dense else None
            saved_roots = [v.wire() for v in local.roots]
            archive.append([size,kept,[] if dense else rows,saved_roots])
            self.blocks.append(Microblock(size,Full(kept,generated=True) if dense else None,() if dense else rows,local.roots))
            for ref in local.roots:
                outside = self.macro.roots[i]
                self.roots.append(paired(outside,ref))
                self.joins += int(bool(outside.count and ref.count))
        self._births(births)
        self._archive = [b'LHfile01',self.width,births,macro_data,archive]

    def _births(self, births):
        self.keys = []
        self.by = {}
        self.births = Directory(TreeHash,True)
        for key,t in births:
            self.keys.append(key)
            self.by[key] = [(t,)]
            self.births.append_leaf(birth_leaf(key,t))

    def fields(self):
        if self._archive is not None:
            return self._archive
        births = [(k,self.by[k][0][0]) for k in self.keys]
        return [b'LHfile01',1,births,Full.freeze(self.macro),[]]

    def pack(self):
        return wire.encode(self.fields())

    @classmethod
    def unpack(cls, blob):
        tag,width,births,macro,blocks = wire.decode(blob)
        require(tag==b'LHfile01' and type(width) is int and width>=1,'bad linear archive')
        result = cls.__new__(cls)
        result._archive = [tag,width,births,macro,blocks]
        result.width = width
        result._births(births)
        result.macro = Full(macro)
        result.blocks = []
        result.roots = list(result.macro.roots) if width==1 else []
        require(width!=1 or not blocks,'unexpected microblock at unit width')
        for i,(size,kept,pieces,roots) in enumerate(blocks):
            local = Microblock(size,Full(kept) if kept is not None else None,pieces,tuple(map(ref_of,roots)))
            result.blocks.append(local)
            result.roots.extend(paired(result.macro.roots[i],ref) for ref in local.roots)
        return result

    def open(self, t, key):
        require(type(t) is int and 0<=t<len(self.roots) and word(key),'invalid historical query')
        if self.width == 1:
            return self.macro.open(t,key)
        i,offset = divmod(t,self.width)
        local = self.blocks[i]
        point = self.macro.open(i,key)
        if point:
            k,h,path = point
            if local.roots[offset].count:
                path += ((False,local.roots[offset]),)
            return k,h,path
        point = local.open(offset,key)
        if point and self.macro.roots[i].count:
            k,h,path = point
            return k,h,path+((True,self.macro.roots[i]),)
        return point
