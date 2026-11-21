"""Online ordered keys supporting predecessor at any original birth cutoff."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Node:
    key: int
    birth: int
    left: object
    right: object
    height: int
    earliest: int


def height(node):
    return node.height if node else 0


def node(key, birth, left=None, right=None):
    earliest = min(birth, left.earliest if left else birth, right.earliest if right else birth)
    return Node(key, birth, left, right, 1 + max(height(left), height(right)), earliest)


def rotate_left(p):
    q = p.right
    return node(q.key, q.birth, node(p.key, p.birth, p.left, q.left), q.right)


def rotate_right(p):
    q = p.left
    return node(q.key, q.birth, q.left, node(p.key, p.birth, q.right, p.right))


def insert(p, key, birth):
    if p is None:
        return node(key, birth)
    if key == p.key:
        return p
    if key < p.key:
        left = insert(p.left, key, birth)
        if height(left) > height(p.right) + 1:
            if key > left.key:
                left = rotate_left(left)
            return rotate_right(node(p.key, p.birth, left, p.right))
        return node(p.key, p.birth, left, p.right)
    right = insert(p.right, key, birth)
    if height(right) > height(p.left) + 1:
        if key < right.key:
            right = rotate_right(right)
        return rotate_left(node(p.key, p.birth, p.left, right))
    return node(p.key, p.birth, p.left, right)


def at(root, key, time):
    left_of_query = []
    while root:
        if root.key <= key:
            left_of_query.append(root)
            root = root.right
        else:
            root = root.left
    for split in reversed(left_of_query):
        if split.birth <= time:
            return split.key
        part = split.left
        if part and part.earliest <= time:
            while True:
                if part.right and part.right.earliest <= time:
                    part = part.right
                elif part.birth <= time:
                    return part.key
                else:
                    part = part.left
    return None
