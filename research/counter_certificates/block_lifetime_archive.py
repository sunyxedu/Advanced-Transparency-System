"""Archive old bounded-delay views with ordinal locators and actual native sibling hashes."""

from bisect import bisect_left, bisect_right

import birth_predecessors
from block_lifetime_directory import Row, handle, label
import external_prefix_caps as wire
from lifetime_transpose import EMPTY, Ref, word
from linear_lifetime_archive import LinearHistory, ref_of
from packed_digit_runs import require


def pack_archive(publisher, *, catalogue=False):
    require(not publisher.pending, 'flush pending releases before exporting this archive')
    keys = sorted(publisher.slot, key=publisher.slot.__getitem__)
    history = []
    for key in keys:
        history.append([[t, row.head, publisher.slot[row.following]] for t, row in publisher.observations[key]])
    native = publisher.slots.native
    nodes = [[0, 0, EMPTY.count, EMPTY.digest]]
    by_ref = {EMPTY: 0}

    def store(ref, left=0, right=0):
        if ref not in by_ref:
            by_ref[ref] = len(nodes)
            nodes.append([left, right, ref.count, ref.digest])
        return by_ref[ref]

    def copy(tree, i):
        ref = tree.refs[i]
        if ref in by_ref:
            return by_ref[ref]
        children = tree.children[i]
        return store(ref, *(copy(tree, x) for x in children)) if children else store(ref)

    blocks = []
    roots = []
    for b, block in enumerate(publisher.blocks):
        end = publisher.blocks[b + 1].first if b + 1 < len(publisher.blocks) else len(publisher.roots)
        local = block.local
        outside = copy(native, handle(block.exterior))
        if local is None:
            blocks.append([block.first, nodes[outside][2], [], []])
            roots.extend([outside] * (end - block.first))
            continue
        if isinstance(local, LinearHistory):
            slots = sorted(publisher.slot[publisher.by_label[k]] for k in local.keys)
            blocks.append([block.first, outside, local.pack(), slots])
            roots.extend(publisher.roots[t].wire() for t in range(block.first,end))
            continue
        # Only edges reached by a genuine version need archival routing words.
        forward = local.forward
        rules = []
        remap = {}

        def rule(v):
            if v not in remap:
                children = forward.children[v]
                item = []
                if children:
                    left, right = children
                    item = [forward.high[left], rule(left), rule(right), local.edge[v, left], local.edge[v, right]]
                remap[v] = len(rules)
                rules.append(item)
            return remap[v]

        directory = []
        for key in sorted((publisher.by_label[k] for k in local.keys), key=publisher.slot.__getitem__):
            rows = [[start, rule(local.entry[i]), local.offset[i]] for start, _, i in local.by[label(key)]]
            directory.append([publisher.slot[key], rows])
        blocks.append([block.first, nodes[outside][2], rules, directory])
        for t, node in enumerate(local.current, block.first):
            inside = copy(local.native, node)
            roots.append(store(publisher.roots[t], outside, inside) if outside and inside else outside or inside)
    tag = b'BLfile02' if publisher.method in ('linear','linear-density') else b'BLfile01'
    fields = [tag, keys, history, nodes, blocks, roots]
    if catalogue:
        from block_lifetime_storage import encode
        fields = encode(fields)
    return wire.encode(fields)


class Reader:
    def __init__(self, blob):
        fields = wire.decode(blob)
        if fields[0]==b'BLstore1':
            from block_lifetime_storage import decode
            fields = decode(fields)
        tag, self.keys, self.history, self.nodes, blocks, self.roots = fields
        require(tag in (b'BLfile01',b'BLfile02') and self.keys[0] == b'', 'wrong bounded-delay archive')
        self.by_key = {key: i for i, key in enumerate(self.keys)}
        self.births = None
        for i, key in enumerate(self.keys[1:], 1):
            self.births = birth_predecessors.insert(self.births, key, self.history[i][0][0])
        self.starts = [b[0] for b in blocks]
        self.blocks = []
        self.composite = {}
        for _,outside,rules,routes in blocks:
            if isinstance(rules,bytes):
                self.composite[len(self.blocks)] = LinearHistory.unpack(rules)
                self.blocks.append((outside,None,routes,None))
            else:
                self.blocks.append((outside,rules,[i for i,_ in routes],dict(routes)))

    def ref(self, i):
        _, _, count, digest = self.nodes[i]
        return Ref(count, digest)

    def root(self, t):
        root = self.roots[t]
        return ref_of(root) if type(root) is bytes else self.ref(root)

    def open(self, t, query):
        require(type(t) is int and 0 <= t < len(self.roots) and word(query), 'unknown date or key')
        k = birth_predecessors.at(self.births, query, t) or b''
        slot = self.by_key[k]
        rows = self.history[slot]
        i = bisect_right(rows, t, key=lambda row: row[0]) - 1
        _, head, following = rows[i]
        block = bisect_right(self.starts, t) - 1
        local_date = t - self.starts[block]
        outside, rules, touched, routes = self.blocks[block]
        if block in self.composite:
            local = self.composite[block]
            point = local.open(local_date,label(k))
            if point:
                extra = ((True,self.ref(outside)),) if outside else ()
                return Row(k,head,self.keys[following]), point[2]+extra
            node = outside
            rank = slot - bisect_left(touched,slot)
            inside = local.roots[local_date]
            extra = ((False,inside),) if inside.count else ()
        else:
            node = self.roots[t]
            extra = ()
            rank = self.rank(slot,local_date,outside,rules,touched,routes)
        path = []
        while self.nodes[node][0]:
            left, right, _, _ = self.nodes[node]
            size = self.nodes[left][2]
            if rank < size:
                path.append((False, self.ref(right)))
                node = left
            else:
                path.append((True, self.ref(left)))
                rank -= size
                node = right
        return Row(k, head, self.keys[following]), tuple(reversed(path))+extra

    @staticmethod
    def rank(slot,local_date,outside,rules,touched,routes):
        if slot in routes:
            lives = routes[slot]
            i = bisect_right(lives, local_date, key=lambda row: row[0]) - 1
            _, v, rank = lives[i]
            while rules[v]:
                split, left, right, offset_l, offset_r = rules[v]
                if local_date < split:
                    rank += offset_l
                    v = left
                else:
                    rank += offset_r
                    v = right
            rank += outside
        else:
            rank = slot - bisect_left(touched, slot)
        return rank
