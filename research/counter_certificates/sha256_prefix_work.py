"""Count direct SHA-256 compression subexpressions shared by any collection of complete messages."""

from struct import pack


def padded(data):
    if type(data) is not bytes or len(data) >= 1 << 61:
        raise ValueError("invalid SHA-256 input")
    return data+b"\x80"+bytes((-len(data)-9) % 64)+pack(">Q", len(data)*8)


class Prefixes:
    def __init__(self):
        self.edges = {}

    def add(self, message):
        """The caller supplies a length-padded block string. Zero names the initial chaining value."""
        if not message or len(message) % 64:
            raise ValueError("incomplete SHA-256 block string")
        parent = 0
        for start in range(0, len(message), 64):
            edge = parent, message[start:start+64]
            child = self.edges.get(edge)
            if child is None:
                child = len(self.edges)+1
                self.edges[edge] = child
            parent = child
        return parent
