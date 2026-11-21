"""Finite dependency recorder for internal hash handles; application routing hashes remain real."""

from collections import Counter
from hashlib import sha256 as real_sha
from struct import pack,unpack


MAGIC = real_sha(b"directory hash recorder handle prefix v1").digest()[:16]
U64 = (1 << 64)-1


def token(i):
    return MAGIC+pack(">QQ",i,i^U64)


class PendingHash:
    def __init__(self,dag,data):
        self.dag = dag
        self.data = bytearray(data)

    def update(self,data):
        self.data.extend(data)

    def digest(self):
        return self.dag.intern(bytes(self.data))

    def hexdigest(self):
        return self.digest().hex()

    def copy(self):
        return PendingHash(self.dag,self.data)


class HashLayers:
    def __init__(self,lanes,original_rows=()):
        self.lanes = lanes
        self.original_leaves = {b"\0"+v for v in original_rows}
        self.nodes = []
        self.memo = {}
        self.roots = []
        self.calls = self.routes = 0

    def sha256(self,data=b"",**_options):
        return PendingHash(self,data)

    def pieces(self,data):
        pos = 0
        while pos < len(data):
            off = data.find(MAGIC,pos)
            if off < 0:
                yield data[pos:]
                break
            if off > pos:
                yield data[pos:off]
            if off+32 > len(data):
                raise ValueError("partial symbolic digest in a structural byte stream")
            i,inv = unpack(">QQ",data[off+16:off+32])
            if i >= len(self.nodes) or inv != (i^U64):
                raise ValueError("ambiguous literal handle marker")
            yield i
            pos = off+32

    def intern(self,data):
        if data.startswith(b"BRROUT01"):
            if MAGIC in data:
                raise ValueError("a structural digest entered key routing")
            self.routes += 1
            return real_sha(data).digest()
        self.calls += 1
        i = self.memo.get(data)
        if i is None:
            i = len(self.nodes)
            self.nodes.append(tuple(self.pieces(data)))
            self.memo[data] = i
        return token(i)

    def material(self,data):
        return b"".join(self.roots[x] if type(x) is int else x for x in self.pieces(data))

    def flush(self,*,compress=False):
        base = len(self.roots)
        starts,finishes = {},{}
        without_raw = {}
        longest = (0,"")
        loads = Counter()
        for i in range(base,len(self.nodes)):
            parts = self.nodes[i]
            size = sum(32 if type(v) is int else len(v) for v in parts)
            depth = max((finishes.get(v,0) for v in parts if type(v) is int),default=0)
            blocks = (size+9+63)//64
            starts[i],finishes[i] = depth,depth+blocks
            raw_leaf = len(parts) == 1 and type(parts[0]) is bytes and parts[0] in self.original_leaves
            without_raw[i] = (max((without_raw.get(v,0) for v in parts if type(v) is int),default=0)
                              +(0 if raw_leaf else blocks))
            if blocks > longest[0]:
                tag = parts[0][:8] if parts and type(parts[0]) is bytes else b""
                known = (b"CPGRPS01",b"CPGRPS02",b"CPGROW02",b"CPGPAIR2",b"CPRAWS01")
                name = (tag.decode() if tag in known else "original/tree leaf" if tag.startswith(b"\x00")
                        else "binary branch" if tag.startswith(b"\x01") else "other structural hash")
                longest = blocks,name
            loads[depth] += 1
            loads[depth+blocks] -= 1
        self.roots.extend([None]*(len(self.nodes)-base))
        ordered = sorted(starts,key=lambda i:starts[i])
        for i in ordered:
            msg = b"".join(self.roots[v] if type(v) is int else v for v in self.nodes[i])
            self.roots[i] = real_sha(msg).digest()
        total = padded = active = prev = 0
        for at,change in sorted(loads.items()):
            total += (at-prev)*active
            padded += (at-prev)*((active+self.lanes-1)//self.lanes)*self.lanes
            active += change
            prev = at
        assert active == 0
        if compress and starts:
            from pathlib import Path
            import sys
            sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
            from geometric_history.packed_sha_calls import native_compress
            from geometric_history.word_sha256 import INITIAL
            iv = b"".join(v.to_bytes(4,"big") for v in INITIAL)
            # Supply children only after their scheduled final block has actually completed.
            ready = dict(enumerate(self.roots[:base]))
            arrivals = {}
            for i in ordered: arrivals.setdefault(starts[i],[]).append(i)
            pending = []
            counted = 0
            for level in range(max(finishes.values())):
                for i in arrivals.get(level,()):
                    body = b"".join(ready[v] if type(v) is int else v for v in self.nodes[i])
                    body += b"\x80"+bytes((55-len(body))%64)+(8*len(body)).to_bytes(8,"big")
                    pending.append((i,0,iv,body))
                counted += ((len(pending)+self.lanes-1)//self.lanes)*self.lanes
                following = []
                for i,off,state,body in pending:
                    state = native_compress(state,body[off:off+64])
                    if off+64 == len(body):
                        assert state == self.roots[i]
                        ready[i] = state
                    else:
                        following.append((i,off+64,state,body))
                pending = following
            assert counted == padded and not pending
        counts = dict(new_digests=len(starts),sha_blocks=total,padded_blocks=padded,
                      depth=max(finishes.values(),default=0),depth_if_raw_leaves_ready=max(without_raw.values(),default=0),
                      requests=self.calls,
                      real_key_routings=self.routes,longest_single_hash_blocks=longest[0],longest_type=longest[1])
        self.calls = self.routes = 0
        return counts
