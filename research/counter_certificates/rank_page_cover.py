"""Choose independent batch certificates or a joint original-root Merkle proof."""

from bisect import bisect_left
from dataclasses import dataclass

from coarse_rank_catalog import number
from packed_digit_runs import require


def split_size(n):
    return 1 << ((n-1).bit_length()-1)


class Directory:
    def __init__(self, domain, retain):
        self.domain, self.count, self.peaks = domain, 0, []
        self.layers = [] if retain else None

    def append(self, root):
        self.append_leaf(self.domain.leaf(number(self.count)+root))

    def append_leaf(self, value):
        h = 0
        while True:
            if h == len(self.peaks):
                self.peaks.append(None)
                if self.layers is not None:
                    self.layers.append([])
            if self.layers is not None:
                self.layers[h].append(value)
            if self.peaks[h] is None:
                self.peaks[h] = value
                break
            value = self.domain.join(self.peaks[h],value)
            self.peaks[h] = None
            h += 1
        self.count += 1

    def root(self):
        result = None
        for peak in self.peaks:
            if peak is not None:
                result = peak if result is None else self.domain.join(peak,result)
        return self.domain.empty if result is None else result

    def at(self, n):
        require(self.layers is not None and 0 <= n <= self.count, 'retained batch directory')
        return DirectoryCut(self,n)


class DirectoryCut:
    def __init__(self, directory, n):
        self.directory, self.n, self.spine = directory, n, {}
        length, result = 0, None
        for h in range(n.bit_length()):
            size = 1 << h
            if n & size:
                start = n-length-size
                peak = directory.layers[h][start >> h]
                result = peak if result is None else directory.domain.join(peak,result)
                length += size
                self.spine[start] = result
        self.root = directory.domain.empty if not n else result

    def subroot(self, start, size):
        if size & (size-1) == 0:
            return self.directory.layers[size.bit_length()-1][start//size]
        require(start+size == self.n,'directory suffix')
        return self.spine[start]

    def extension(self, old):
        require(type(old) is int and 0 <= old <= self.n, 'directory prefix')
        if old == 0 or old == self.n:
            return ()
        path = boundary_siblings(old, self.n)
        return (self.subroot(old-1, 1), *(self.subroot(start, size) for _, start, size in reversed(path)))


def boundary_siblings(old, new):
    """Siblings of the last old leaf. A left sibling survives prefix truncation."""
    start, size, path = 0, new, []
    while size > 1:
        left = split_size(size)
        if old <= start+left:
            path.append((False, start+left, size-left))
            size = left
        else:
            path.append((True, start, left))
            start, size = start+left, size-left
    return path


def verify_directory_extension(domain, old, new, old_root, new_root, proof):
    require(type(old) is int and type(new) is int and 0 <= old <= new < 1 << 64 and
            type(proof) is tuple and len(proof) <= new.bit_length()+1 and
            all(type(x) is bytes and len(x) == 32 for x in (old_root, new_root)), 'original directory endpoints')
    if old == 0:
        require(not proof and old_root == domain.empty and (new > 0 or new_root == domain.empty), 'empty prefix')
        return
    if old == new:
        require(not proof and old_root == new_root, 'same completed batches')
        return
    path = boundary_siblings(old, new)
    require(len(proof) == 1+len(path) and all(type(x) is bytes and len(x) == 32 for x in proof),
            'directory extension path')
    prefix = full = proof[0]
    for (left, _, _), sibling in zip(reversed(path), proof[1:]):
        if left:
            prefix, full = domain.join(sibling, prefix), domain.join(sibling, full)
        else:
            full = domain.join(full, sibling)
    require(prefix == old_root and full == new_root, 'directory prefix hashes')


@dataclass
class Choice:
    cost: int
    cut: tuple = ()
    children: tuple = ()


class Cover:
    def __init__(self, n, targets, digest_bytes, certificate_bytes):
        require(type(n) is int and 0 <= n < 1 << 64 and type(targets) is tuple and
                all(type(i) is int and 0 <= i < n for i in targets) and
                all(a < b for a,b in zip(targets,targets[1:])), 'original directory targets')
        require(type(digest_bytes) is int and digest_bytes > 0 and
                type(certificate_bytes) is int and certificate_bytes > 0,'byte costs')
        self.n, self.targets = n, targets
        self.decisions = 0
        h, c = digest_bytes, certificate_bytes

        def choose(start, size, lo, hi):
            self.decisions += 1
            if hi == lo:
                return Choice(h)
            if size == 1:
                return Choice(0)
            skipped = 0
            if size & (size-1) == 0:
                height = (targets[lo] ^ targets[hi-1]).bit_length()
                skipped = size.bit_length()-1-height
                size = 1 << height
                start = targets[lo] & -size
            children = ()
            if size > 1:
                half = split_size(size)
                mid = bisect_left(targets,start+half,lo,hi)
                children = (choose(start,half,lo,mid),choose(start+half,size-half,mid,hi))
            expand = skipped*h+sum(child.cost for child in children)
            conceal = h+c*(hi-lo)
            return Choice(expand,children=children) if expand <= conceal else Choice(conceal,(lo,hi))

        signed = []
        if targets:
            plan = choose(0,n,0,len(targets))
            if c*len(targets) < plan.cost:
                plan = Choice(c*len(targets),(0,len(targets)))
            self.cost = plan.cost
            stack = [plan]
            while stack:
                node = stack.pop()
                if node.cut:
                    a,b = node.cut
                    signed.extend(targets[a:b])
                else:
                    stack.extend(reversed(node.children))
        else:
            self.cost = 0
        self.signed = tuple(signed)
        independent = set(signed)
        self.linked = tuple(i for i in targets if i not in independent)

    def traverse(self, leaf, hidden, join):
        if not self.linked:
            return None
        cursor = 0

        def visit(start, size):
            nonlocal cursor
            if cursor == len(self.linked) or self.linked[cursor] >= start+size:
                return hidden(start,size)
            if size == 1:
                require(self.linked[cursor] == start,'directory leaf')
                cursor += 1
                return leaf(start)
            left = split_size(size)
            return join(visit(start,left),visit(start+left,size-left))

        root = visit(0,self.n)
        require(cursor == len(self.linked),'directory traversal')
        return root

    def siblings(self, cut):
        require(cut.n == self.n,'original directory version')
        hashes = []
        self.traverse(lambda i: None,lambda start,size: hashes.append(cut.subroot(start,size)),
                      lambda left,right: None)
        return tuple(hashes)

    def verify(self, domain, root, batch_roots, siblings):
        require(type(siblings) is tuple and len(siblings) <= len(self.linked)*self.n.bit_length(),
                'directory proof length')
        used = 0

        def hidden(start, size):
            nonlocal used
            require(used < len(siblings) and type(siblings[used]) is bytes and len(siblings[used]) == 32,
                    'directory sibling')
            value = siblings[used]
            used += 1
            return value

        value = self.traverse(lambda i: domain.leaf(number(i)+batch_roots[i]),hidden,domain.join)
        require(used == len(siblings) and (not self.linked or value == root),'original directory proof')
