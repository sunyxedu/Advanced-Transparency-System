"""Prior-art MMB manager with deterministic linear historical topology.

Standalone relation diagnostic, promoted from the preserved reference backend.
Append uses at most five internal hashes. Historical proof metadata takes
O(log n) word work and scratch; this is not a total O(log increment) CPU claim.
Python containers do not establish native allocator or cryptographic bounds.
"""
from dataclasses import dataclass
from hashlib import sha256


class Domains:
    def __init__(self,context,kind):
        self.prefix = b'ats-net-belt/v1\0'+bytes.fromhex(context)+kind.encode()+b'\0'
        self.empty = sha256(self.prefix+b'E').digest()

    def leaf(self,blob):
        return sha256(self.prefix+b'L'+blob).digest()

    def join(self,left,right):
        assert len(left) == len(right) == 32
        return sha256(self.prefix+b'N'+left+right).digest()


class Arena:
    def __init__(self):
        self.items,self.free = [],[]

    def insert(self,value):
        if self.free:
            index = self.free.pop(); self.items[index] = value
        else:
            index = len(self.items); self.items.append(value)
        return index

    def get(self,index):
        assert index is not None and self.items[index] is not None
        return self.items[index]

    def remove(self,index):
        value = self.get(index)
        self.items[index] = None; self.free.append(index)
        return value

    def live(self):
        return len(self.items)-len(self.free)


@dataclass
class Peak:
    root: object
    height: int
    previous: object
    region: object
    range_root: object


@dataclass
class Region:
    previous: object
    last_peak: int
    belt_root: object


class Manager:
    def __init__(self,domains,retain,limit):
        self.domains,self.limit = domains,limit
        self.count,self.joins,self.maximum_joins = 0,0,0
        self.peaks,self.regions,self.pairs = Arena(),Arena(),[]
        self.head,self.last_region = None,None
        self.archive = [] if retain else None

    @property
    def root(self):
        return self.domains.empty if self.last_region is None else self.regions.get(self.last_region).belt_root

    def join(self,left,right):
        self.joins += 1
        return self.domains.join(left,right)

    def split_after(self,left,right_height):
        item = self.peaks.get(left)
        return (item.height-right_height == 2 or
                (item.previous is not None and self.peaks.get(item.previous).height == item.height))

    def refresh_range(self,peak):
        item = self.peaks.get(peak)
        before = None if item.previous is None else self.peaks.get(item.previous)
        item.range_root = (self.join(before.range_root,item.root)
                           if before is not None and before.region == item.region else item.root)
        self.regions.get(item.region).last_peak = peak

    def refresh_belt(self,region):
        item = self.regions.get(region)
        right = self.peaks.get(item.last_peak).range_root
        item.belt_root = (right if item.previous is None else
                          self.join(self.regions.get(item.previous).belt_root,right))

    def append_leaf(self,root):
        assert type(root) is bytes and len(root) == 32
        self._append_value(root)

    def _append_value(self,root):
        """Apply the original topology to an already validated value in this manager's domain."""
        assert self.count < self.limit
        before = self.joins
        leaf = self.peaks.insert(Peak(root,0,self.head,None,root))
        if self.head is not None and not self.split_after(self.head,0):
            region = self.peaks.get(self.head).region
        else:
            region = self.regions.insert(Region(self.last_region,leaf,root))
        self.peaks.get(leaf).region = region
        self.last_region = region
        if self.head is not None and self.peaks.get(self.head).height == 0:
            self.pairs.append(leaf)
        self.head = leaf
        if self.archive is not None:
            self.archive.append(root)
        merged = self.pairs.pop() if self.pairs else None
        if merged is not None:
            item = self.peaks.get(merged)
            old_region = item.region
            left = self.peaks.remove(item.previous)
            assert left.height == item.height and left.region == item.region
            item.root = self.join(left.root,item.root)
            item.height += 1; item.previous = left.previous
            if self.archive is not None:
                self.archive.append(item.root)
            if left.previous is not None:
                previous = self.peaks.get(left.previous)
                if previous.region != old_region and not self.split_after(left.previous,item.height):
                    item.region = previous.region
                    if self.last_region == old_region:
                        self.last_region = previous.region
                    else:
                        last = self.regions.get(self.last_region)
                        assert last.previous == old_region
                        last.previous = previous.region
                    self.regions.remove(old_region)
                if previous.height == item.height:
                    self.pairs.append(merged)
            self.refresh_range(merged)
        if merged != leaf:
            self.refresh_range(leaf)
        if merged is not None:
            region = self.peaks.get(merged).region
            if region != self.last_region:
                assert self.regions.get(self.last_region).previous == region
                self.refresh_belt(region)
        self.refresh_belt(self.last_region)
        self.count += 1
        used = self.joins-before
        assert used <= 5
        self.maximum_joins = max(self.maximum_joins,used)
        if self.archive is not None:
            assert len(self.archive) == 2*self.count-((self.count+1).bit_length()-1)

    def mountain(self,start,height,endpoint):
        assert self.archive is not None and 0 <= height < self.limit.bit_length()+1
        width = 1 << height
        assert start >= 0 and start % width == 0 and start+width <= endpoint <= self.count
        birth = start+1 if not height else start+width+width//2-1
        assert birth <= endpoint
        padded = 2*start+3*width
        index = padded-(padded.bit_length()-1)-2
        return self.archive[index]

    def accounting(self):
        H = (self.count+1).bit_length()
        assert len(self.peaks.items) <= 2*H+2 and len(self.regions.items) <= 2*H+2
        assert len(self.pairs) <= H+1
        return dict(leaves=self.count,internal_hashes=self.joins,max_internal_hashes=self.maximum_joins,
            retained_mountains=0 if self.archive is None else len(self.archive),
            current_peaks=self.peaks.live(),current_regions=self.regions.live(),
            allocated_peak_slots=len(self.peaks.items),allocated_region_slots=len(self.regions.items),
            pending_pairs=len(self.pairs),retains_history=self.archive is not None)


class BaseStore:
    def __init__(self,domains,limit):
        self.domains = domains
        self.manager = Manager(domains,True,limit)
        self.items = []

    @property
    def count(self): return self.manager.count

    def append(self,blob,prehashed=None):
        assert type(blob) is bytes and self.count < self.manager.limit
        ordinal = self.count
        self.manager.append_leaf(self.domains.leaf(blob) if prehashed is None else prehashed)
        self.items.append(blob)
        return ordinal


@dataclass(eq=False)
class Node:
    start: int
    count: int
    height: object
    children: object = None
    peer: object = None
    equal_old: bool = False
    cached: object = None

    @property
    def end(self): return self.start+self.count


class Work:
    def __init__(self):
        self.created,self.peaks,self.combines,self.preorder_visits = 0,0,0,0
        self.interval_compares,self.shape_checks,self.region_advances = 0,0,0
        self.cut_visits,self.path_visits,self.close_visits,self.hash_visits = 0,0,0,0
        self.archive_reads,self.joins,self.perfect_splits = 0,0,0

    def accounting(self):
        fields = vars(self).copy()
        fields['metadata_steps'] = sum(value for key,value in fields.items()
                                      if key not in ('archive_reads','joins'))
        return fields


class Topology:
    def __init__(self,count,work=None):
        assert type(count) is int and count >= 0
        self.count,self.work,self.root = count,Work() if work is None else work,None
        if count == 0: return
        t = (count+1).bit_length()-1
        heights = [j+(((count+1) >> j)&1) for j in reversed(range(t))]
        peaks,start = [],0
        for height in heights:
            width = 1 << height
            peaks.append(self.node(start,width,height)); start += width
            self.work.peaks += 1
        assert start == count
        regions,current = [],peaks[0]
        for i,peak in enumerate(peaks[1:],1):
            split = heights[i-1]-heights[i] == 2 or (i >= 2 and heights[i-2] == heights[i-1])
            if split:
                regions.append(current); current = peak
            else: current = self.combine(current,peak)
        regions.append(current)
        self.root = regions[0]
        for region in regions[1:]: self.root = self.combine(self.root,region)

    def node(self,start,count,height,children=None):
        self.work.created += 1
        if height is not None:
            assert count == 1 << height and start % count == 0
        return Node(start,count,height,children)

    def combine(self,left,right):
        assert left.end == right.start
        self.work.combines += 1
        if left.height is not None and left.height == right.height:
            return self.node(left.start,left.count+right.count,left.height+1)
        return self.node(left.start,left.count+right.count,None,(left,right))

    def children(self,node):
        if node.children is None:
            assert node.height is not None and node.height > 0
            half = node.count//2
            node.children = (self.node(node.start,half,node.height-1),
                             self.node(node.start+half,half,node.height-1))
            self.work.perfect_splits += 1
        return node.children

    def preorder(self):
        out,stack = [],[] if self.root is None else [self.root]
        while stack:
            node = stack.pop(); out.append(node); self.work.preorder_visits += 1
            if node.height is None:
                left,right = node.children
                stack.append(right); stack.append(left)
        # This assertion is diagnostic, not a sorting operation.
        assert all((a.start,-a.count) < (b.start,-b.count) for a,b in zip(out,out[1:]))
        return out


def match_explicit(old,new):
    """Interval merge then bottom-up exact ordered-shape equality."""
    left,right = old.preorder(),new.preorder()
    i,j = 0,0
    while i < len(left) and j < len(right):
        a,b = left[i],right[j]
        old_key,new_key = (a.start,-a.count),(b.start,-b.count)
        new.work.interval_compares += 1
        if old_key < new_key: i += 1
        elif old_key > new_key: j += 1
        else:
            b.peer = a; i += 1; j += 1
    for node in reversed(right):
        peer = node.peer; new.work.shape_checks += 1
        if peer is None: continue
        if node.height is not None or peer.height is not None:
            node.equal_old = node.height == peer.height
        else:
            x,y = node.children; a,b = peer.children
            node.equal_old = (x.start == a.start and x.count == a.count and
                              y.start == b.start and y.count == b.count and
                              x.equal_old and y.equal_old)
    return [node for node in left if node.height is not None]


def common_cut(old,new):
    assert 0 < old.count < new.count
    regions = match_explicit(old,new)
    cursor,cut,stack = 0,[],[new.root]
    while stack:
        node = stack.pop(); new.work.cut_visits += 1
        if node.start >= old.count:
            cut.append(node); continue
        compatible = node.end <= old.count and node.equal_old
        if node.height is not None and not compatible:
            while cursor < len(regions) and regions[cursor].end <= node.start:
                cursor += 1; new.work.region_advances += 1
            if cursor < len(regions):
                region = regions[cursor]
                compatible = (region.start <= node.start and node.end <= region.end and
                              (node.start-region.start) % node.count == 0)
        if compatible: cut.append(node)
        else:
            left,right = new.children(node)
            stack.append(right); stack.append(left)
    assert sum(node.count for node in cut) == new.count
    return cut


class Store(BaseStore):
    def hash_node_linear(self,node,topology):
        work = topology.work; work.hash_visits += 1
        if node.cached is not None: return node.cached
        if node.height is not None:
            born = node.start+1 if node.height == 0 else node.end+node.count//2-1
            if born <= topology.count:
                work.archive_reads += 1
                node.cached = self.manager.mountain(node.start,node.height,topology.count)
                return node.cached
        left,right = topology.children(node)
        work.joins += 1
        node.cached = self.domains.join(self.hash_node_linear(left,topology),
                                       self.hash_node_linear(right,topology))
        return node.cached

    def root(self,count=None,work=None):
        n = self.count if count is None else count
        assert 0 <= n <= self.count
        if n == self.count and self.manager.regions is not None: return self.manager.root
        if not n: return self.domains.empty
        topology = Topology(n,work)
        return self.hash_node_linear(topology.root,topology)

    def inclusion(self,index,count,work=None):
        assert type(index) is int and 0 <= index < count <= self.count
        topology = Topology(count,work)
        path,node = [],topology.root
        while node.count > 1:
            topology.work.path_visits += 1
            left,right = topology.children(node)
            if index < right.start:
                path.append(self.hash_node_linear(right,topology)); node = left
            else:
                path.append(self.hash_node_linear(left,topology)); node = right
        return list(reversed(path))

    def consistency(self,old,new,work=None):
        assert 0 <= old <= new <= self.count
        if old == 0 or old == new: return []
        work = Work() if work is None else work
        a,b = Topology(old,work),Topology(new,work)
        return [self.hash_node_linear(node,b) for node in common_cut(a,b)]


def verify_inclusion(domains,blob,index,count,root,proof,work=None):
    assert type(index) is int and type(count) is int and 0 <= index < count
    topology = Topology(count,work)
    node,directions = topology.root,[]
    while node.count > 1:
        topology.work.path_visits += 1
        left,right = topology.children(node)
        side = int(index >= right.start); directions.append(side)
        node = right if side else left
    assert len(proof) == len(directions)
    value = domains.leaf(blob)
    for side,other in zip(reversed(directions),proof):
        assert type(other) is bytes and len(other) == 32
        value = domains.join(other,value) if side else domains.join(value,other)
        topology.work.joins += 1
    assert value == root


def verify_consistency(domains,old,old_root,new,new_root,proof,work=None):
    assert type(old) is int and type(new) is int and 0 <= old <= new
    if old == 0:
        assert old_root == domains.empty and not proof
        return
    if old == new:
        assert old_root == new_root and not proof
        return
    work = Work() if work is None else work
    a,b = Topology(old,work),Topology(new,work)
    cut = common_cut(a,b)
    assert len(proof) == len(cut) and all(type(x) is bytes and len(x) == 32 for x in proof)
    def close(topology):
        cursor = 0
        def visit(node):
            nonlocal cursor
            work.close_visits += 1
            assert cursor < len(cut)
            other = cut[cursor]
            if node.start == other.start and node.count == other.count:
                value = proof[cursor]; cursor += 1; return value
            left,right = topology.children(node)
            work.joins += 1
            return domains.join(visit(left),visit(right))
        return visit(topology.root),cursor
    previous,used = close(a)
    assert previous == old_root and sum(node.count for node in cut[:used]) == old
    current,used = close(b)
    assert current == new_root and used == len(cut)
