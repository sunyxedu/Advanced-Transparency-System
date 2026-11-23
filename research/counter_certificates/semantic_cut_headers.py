"""Original Patricia last/count heads. Leave the separate nested terminal commitment opaque."""

from ct_balance_log import route
from monotone_graph import Reader
from packed_digit_runs import require
from semantic_cut_replay import EMPTY_TAIL, Tail
import single_posting_merkle as pat


def arguments(keys, size):
    names = {route(k): k for k in keys}
    require(len(names) == len(keys) and 0 < size < 1 << 64, "ambiguous or oversized outer directory")
    return names, tuple(sorted(names)), max(1, (size.bit_length() + 7) // 8)


def split(keys, bit):
    return tuple(k for k in keys if not pat.direction(k, bit)), tuple(k for k in keys if pat.direction(k, bit))


def make(tree, keys, size):
    _, routes, width = arguments(keys, size)
    body = bytearray(b"SCtails1")
    def walk(node, asked):
        if node is None:
            body.append(0)
        elif not asked:
            body.extend(b"\x01" + node.digest)
        elif isinstance(node, pat.Leaf):
            if node.key in asked:
                body.append(2)
                i = asked.index(node.key)
                body.extend(i.to_bytes(((len(asked) - 1).bit_length() + 7) // 8, "big"))
            else:
                body.extend(b"\x04" + node.key.to_bytes(32, "big"))
            body.extend(node.head.last.to_bytes(width, "big"))
            body.extend(node.head.count.to_bytes(width, "big"))
            body.extend(node.head.posting)
        else:
            body.extend(bytes([3, node.bit]))
            left, right = split(asked, node.bit)
            walk(node.left, left)
            walk(node.right, right)
    if routes:
        walk(tree, routes)
    return bytes(body)


def read(root, keys, size, packet):
    names, routes, width = arguments(keys, size)
    r = Reader(packet)
    require(r.take(8) == b"SCtails1", "wrong outer head header")
    result = dict.fromkeys(keys, EMPTY_TAIL)
    def walk(asked, parent):
        tag = r.number(1)
        if not tag:
            require(parent == -1, "empty internal Patricia node")
            return pat.EMPTY
        if not asked:
            require(tag == 1, "gratuitous Patricia opening")
            return r.take(32)
        if tag in (2, 4):
            if tag == 2:
                index = r.number(((len(asked) - 1).bit_length() + 7) // 8)
                require(index < len(asked), "invalid outer head reference")
                k = asked[index]
            else:
                k = r.number(32)
                require(k not in asked, "queried outer head hidden as neighbor")
            head = pat.Head(r.number(width), r.number(width), r.take(32))
            tail = Tail(head.count, head.last - 1)
            tail.check(size)
            if tag == 2:
                result[names[k]] = tail
            return pat.leaf(k, head).digest
        require(tag == 3, "missing Patricia split")
        bit = r.number(1)
        require(bit > parent, "unordered Patricia branch")
        left, right = split(asked, bit)
        return pat.fork_hash(bit, walk(left, bit), walk(right, bit))
    if routes:
        require(walk(routes, -1) == root, "outer posting heads differ from original mapping")
    r.done()
    return result
