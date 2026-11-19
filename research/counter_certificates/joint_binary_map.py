"""A joint old cut and root reconstruction for the unmodified single Patricia posting dictionary."""

from bisect import bisect_left
from dataclasses import dataclass

from balance_radix import wrapped_digest
from ct_balance_log import GENESIS, Posting, SourceArchive, State, increment_bytes, opening_evidence, route
from ct_semantic_index import bound_leaf
from hash_replay_batch import digest
from packed_digit_runs import require
from single_posting_merkle import Branch,Directory,EMPTY,Head,Leaf,direction,fork_hash,leaf


@dataclass(frozen=True, slots=True)
class Hidden:
    digest: bytes


def sample(node):
    return node if type(node) is Leaf else node.anchor


def distance(node):
    return 0 if type(node) is Leaf else node.anchor_depth


def fork(bit,left,right):
    searchable = [n for n in (left,right) if type(n) is Leaf or type(n) is Branch and n.anchor is not None]
    require(searchable,"no authenticated descendant for joint split")
    child = min(searchable,key=distance)
    return Branch(bit,left,right,fork_hash(bit,left.digest,right.digest),sample(child),distance(child)+1)


def prefix_start(key,bit):
    return (key>>(256-bit)) << (256-bit)


def midpoint(key,bit):
    return prefix_start(key,bit) | (1 << (255-bit))


def anchor(node):
    if type(node) is Leaf:
        return node
    side = direction(node.anchor.key,node.bit)
    return (fork(node.bit,Hidden(node.left.digest),anchor(node.right)) if side else
            fork(node.bit,anchor(node.left),Hidden(node.right.digest)))


def old_cut(node,keys,first,last):
    if node is None:
        return None
    if first==last:
        return Hidden(node.digest)
    if type(node) is Leaf:
        return node
    b,rep = node.bit,sample(node).key
    low = prefix_start(rep,b)
    a = bisect_left(keys,low,first,last)
    z = bisect_left(keys,low+(1<<(256-b)),a,last)
    if a==z:
        return anchor(node)
    mid = bisect_left(keys,midpoint(rep,b),a,z)
    return fork(b,old_cut(node.left,keys,a,mid),old_cut(node.right,keys,mid,z))


def merge(node,keys,values,first,last):
    if first==last:
        return node
    require(type(node) is not Hidden,"changed key hidden inside an old subtree")
    lo,hi = keys[first],keys[last-1]
    if node is not None:
        rep = sample(node).key
        lo,hi = min(lo,rep),max(hi,rep)
    if lo==hi and type(node) is not Branch:
        return values[first]
    split = 256-(lo^hi).bit_length()
    if type(node) is Branch:
        split = min(split,node.bit)
    mid = bisect_left(keys,midpoint(lo,split),first,last)
    a = b = None
    if type(node) is Branch and node.bit == split:
        a,b = node.left,node.right
    elif node is not None:
        if direction(rep,split):
            b = node
        else:
            a = node
    return fork(split,merge(a,keys,values,first,mid),merge(b,keys,values,mid,last))


def encode_cut(cut,tape,references=None):
    if cut is None:
        tape.append(0)
    elif type(cut) is Hidden:
        require(digest(cut.digest),"invalid hidden binary subtree")
        tape.extend(b"\1"+cut.digest)
    elif type(cut) is Leaf:
        if references is not None and cut.key in references:
            tape.extend(b"\4"+references[cut.key].to_bytes(4,"big"))
        else:
            tape.extend(b"\2"+cut.key.to_bytes(32,"big")+cut.head.encode()[1:])
    else:
        tape.extend(bytes((3,cut.bit)))
        encode_cut(cut.left,tape,references)
        encode_cut(cut.right,tape,references)


class JointDirectory(Directory):
    def put_batch(self, changes):
        keys = sorted(changes)
        values = [leaf(k,changes[k]) for k in keys]
        cut = old_cut(self.node,keys,0,len(keys))
        new = merge(self.node,keys,values,0,len(keys))
        require((cut.digest if cut else EMPTY)==self.root,"wrong previous binary cut")
        self.node = new
        return cut


class Archive(SourceArchive):
    def __init__(self,mapper):
        super().__init__(mapper)
        self.code = b"\x22"
        self.directory = JointDirectory()

    def prepare(self,records,labels,source):
        before,tape,local,keys = self.source_batch(records,labels,source)
        changes = {}
        increments = bytearray()
        for key in keys:
            if key not in self.postings:
                self.postings[key] = Posting()
            posting = self.postings[key]
            for i in local.positions[key]:
                pos = before.size+i
                posting.positions.append(pos)
                inc = posting.belt.append_leaf(bound_leaf(pos,self.hashes[pos]))
                increments.extend(increment_bytes(inc))
            changes[route(key)] = Head(posting.positions[-1]+1,len(posting.positions),posting.belt.root)
        cut = self.directory.put_batch(changes)
        if keys:
            encode_cut(cut,tape)
            tape.extend(increments)
        root = self.directory.root
        self.state = State(len(self.records),self.belt.root,GENESIS.mapping if root==EMPTY else wrapped_digest(root))
        return bytes(tape),before,self.state

    def evidence(self,pin,key,low,high,latest):
        return opening_evidence(self,pin,key,low,high,latest)
