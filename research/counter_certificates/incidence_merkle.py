"""Persistent packed Merkle arrays and per-key chronological postings for signed publication batches."""

from dataclasses import dataclass
from hashlib import sha256

from packed_digit_runs import require
from rank_page_cover import split_size


def word(n):
    require(type(n) is int and 0 <= n < 1 << 64,'value exceeds native address width')
    return n.to_bytes(8,'big')


def is_hash(h):
    return type(h) is bytes and len(h) == 32


def hash_bytes(tag,payload=b''):
    return sha256(tag+payload).digest()


EMPTY = hash_bytes(b'IncEmpty')
BANK = b'IncBank1'
POST = b'IncPost1'


@dataclass(frozen=True,eq=False,slots=True)
class Node:
    digest: bytes
    left: object = None
    right: object = None
    value: object = None


def digest(node):
    return EMPTY if node is None else node.digest


def opaque(h):
    require(is_hash(h) and h != EMPTY,'invalid nonempty native subtree')
    return Node(h)


def join(tag,a,b):
    return Node(hash_bytes(tag,a.digest+b.digest),a,b)


def post_leaf(pos,raw):
    require(is_hash(raw),'invalid original leaf digest')
    return Node(hash_bytes(b'IncAtom1',word(pos)+raw),value=(pos,raw))


def height(n):
    return max(0,n-1).bit_length()


def patch_marks(positions,h):
    levels = [set(positions)]
    for _ in range(h):
        levels.append({i >> 1 for i in levels[-1]})
    return levels


def ordered_slots(items,n):
    """Enumerate selected slots in order in the time of their shared binary frontier."""
    if len(items) <= 1:
        return list(items)
    h = height(n)
    layers = patch_marks(items,h)
    todo,out = [(h,0)],[]
    while todo:
        lev,i = todo.pop()
        if i not in layers[lev]:
            continue
        if lev == 0:
            out.append(i)
        else:
            todo.extend(((lev-1,2*i+1),(lev-1,2*i)))
    return out


def array_patch(old_n,new_n,before,after,*,root=None,proof=None):
    """Open and replace the same marked leaf set on one common enclosing dyadic grid."""
    require(type(old_n) is int and type(new_n) is int and 0 <= old_n < 1 << 64 and
            0 <= new_n < 1 << 64,'bad packed array population')
    positions = before.keys()|after.keys()
    require(positions and all(type(i) is int and 0 <= i < max(old_n,new_n) for i in positions),'bad packed update slots')
    h = height(max(old_n,new_n))
    marked = patch_marks(positions,h)
    output = []
    require(proof is None or all(map(is_hash,proof)),'invalid packed frontier hashes')
    sides = None if proof is None else iter(proof)
    joins = 0
    def combine(a,b):
        nonlocal joins
        if b is None:
            return a
        require(a is not None,'hole inside a packed native vector')
        joins += 1
        return join(BANK,a,b)
    def go(v,start,lev):
        extent = 1 << lev
        o = min(extent,max(0,old_n-start))
        n = min(extent,max(0,new_n-start))
        if start >> lev not in marked[lev]:
            require(o == n,'unopened change in array population')
            if not o:
                return None,None
            if sides is None:
                require(v is not None,'missing original array subtree')
                output.append(v.digest)
                node = v
            else:
                node = opaque(next(sides,None))
            return node,node
        if lev == 0:
            a,b = before.get(start),after.get(start)
            require((a is not None) == bool(o) and (b is not None) == bool(n),'missing or extra packed slot')
            if sides is None:
                require(digest(v) == digest(a),'publisher used the wrong physical old row')
            return a,b
        half = extent//2
        if sides is None and o > half:
            require(v.left is not None and v.right is not None,'opaque publisher array node')
            l,r = v.left,v.right
        else:
            l,r = v,None
        a,b = go(l,start,lev-1)
        c,d = go(r,start+half,lev-1)
        return combine(a,c),combine(b,d)
    old,new = go(root,0,h)
    require(sides is None or next(sides,None) is None,'extra packed frontier hash')
    return old,new,output,joins


def nth(root,n,i,cut=split_size):
    require(type(i) is int and 0 <= i < n,'invalid original leaf rank')
    while n > 1:
        k = cut(n)
        if i < k:
            n,root = k,root.left
        else:
            n,i,root = n-k,i-k,root.right
    return root


def array_path(root,n,i):
    require(type(i) is int and 0 <= i < n,'invalid requested bank slot')
    sides = []
    while n > 1:
        k = split_size(n)
        if i < k:
            sides.append(root.right.digest)
            n,root = k,root.left
        else:
            sides.append(root.left.digest)
            n,i,root = n-k,i-k,root.right
    return root,sides


def read_path(n,i,row,sides):
    require(type(n) is int and type(i) is int and 0 <= i < n < 1 << 64,'bad claimed bank slot')
    directions = []
    while n > 1:
        k = split_size(n)
        directions.append(i >= k)
        if i < k:
            n = k
        else:
            n,i = n-k,i-k
    require(len(sides) == len(directions) and all(map(is_hash,sides)),'bad bank path length or hash')
    h = row.digest
    for right,side in zip(reversed(directions),reversed(sides),strict=True):
        h = hash_bytes(BANK,side+h if right else h+side)
    return h


def post_split(n):
    return n//2 if n & (n-1) == 0 else n-(n & -n)


def old_widths(n,added):
    require(type(n) is int and 0 <= n and type(added) is int and 0 < added and n+added < 1 << 64,'bad posting append')
    bit = (n ^ (n+added)).bit_length()-1
    changed = n & ((1 << bit)-1)
    keep = n-changed
    sizes = []
    while changed:
        z = changed & -changed
        sizes.append(z)
        changed -= z
    return keep,sizes[::-1]


def post_parts(root,n,added):
    keep,widths = old_widths(n,added)
    pieces = []
    for _ in range(len(widths)+bool(keep)-1):
        require(root.left is not None and root.right is not None,'unavailable old posting operands')
        pieces.append(root.right)
        root = root.left
    if root is not None:
        pieces.append(root)
    return pieces[::-1]


def fold_post(parts):
    root = None
    for v in parts:
        root = v if root is None else join(POST,root,v)
    return root


def posting_transition(n,source,parts):
    keep,widths = old_widths(n,len(source))
    require(len(parts) == len(widths)+bool(keep),'wrong number of old posting pieces')
    original = fold_post(parts)
    remaining = parts[:1] if keep else []
    stack = list(zip(widths,parts[len(remaining):],strict=True))
    work = max(0,len(parts)-1)
    for p,h in source:
        node,size = post_leaf(p,h),1
        while stack and stack[-1][0] == size:
            node = join(POST,stack.pop()[1],node)
            size *= 2
            work += 1
        stack.append((size,node))
    ending = [*remaining,*[v for _,v in stack]]
    return original,fold_post(ending),work+len(ending)-1


def append_post(n,old_hash,source,parts):
    old,new,work = posting_transition(n,source,parts)
    require(digest(old) == old_hash,'old posting suffix differs from its authorized root')
    return new,work


def interval_cut(root,n,lo,hi,leaves=None,sides=None):
    """Authenticate a consecutive rank range, using only its leaf preimages and ordered boundary hashes."""
    require(type(n) is int and type(lo) is int and type(hi) is int and 0 <= lo < hi <= n < 1 << 64,
            'bad requested posting rank interval')
    source = None if leaves is None else iter(leaves)
    words = None if sides is None else iter(sides)
    require((source is None) == (words is None),'incomplete posting opening')
    require(sides is None or all(map(is_hash,sides)),'invalid posting boundary hash')
    out,hidden = [],[]
    def go(v,start,count):
        if start >= hi or start+count <= lo:
            if source is None:
                hidden.append(v.digest)
                return v
            return opaque(next(words,None))
        if count == 1:
            if source is None:
                out.append(v.value)
                return v
            item = next(source,None)
            require(item is not None,'missing opened posting leaf')
            return post_leaf(*item)
        left = post_split(count)
        a = go(v.left if v else None,start,left)
        b = go(v.right if v else None,start+left,count-left)
        return v if source is None else join(POST,a,b)
    result = go(root,0,n)
    marker = object()
    require(source is None or (next(source,marker) is marker and next(words,marker) is marker),'extra posting opening')
    return result,out,hidden
