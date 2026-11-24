"""Issue old Patricia multiproofs from path-class offsets and verify at the original head."""

from pathlib import Path

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from native_bounded_proof import prove as emit
from native_parent_words import ZERO, present, xor
from native_path_gauges import references
from packed_digit_runs import require
from vindex_dated_storage import _Sections, _packed, _rank, _write


MAGIC = b'VIpath01'
SPARSE = b'VIpath02'


def write(history, classes, path, *, sparse=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    j = history.branch_rows
    words = classes.words_for(history.hashes)
    require(len(words) == classes.words, 'unexpected native path word count')
    sections = {
        'hold': _rank(bytearray(v in words for v in range(j))),
        'words': (b''.join(words[v] for v in sorted(words)), []),
    }
    if sparse:
        extra = classes.groups[len(classes.paths.floating):]
        data = bytearray(varint(len(extra)))
        for group in extra:
            data.extend(varint(len(group)))
            previous = -1
            for v in sorted(group):
                data.extend(varint(v-previous-1))
                previous = v
        sections['cuts'] = bytes(data), []
    else:
        sections['groups'] = _packed(classes.rep.get(v,-1)+1 for v in range(j))
    return _write(path, SPARSE if sparse else MAGIC, [history.identity,j], sections)


class Bank:
    def __init__(self, path, identity, public):
        self.table = _Sections(path, (MAGIC,SPARSE), mapped=True, meter=False)
        actual,self.j = self.table.config
        if actual != identity:
            self.table.close()
            raise ValueError('path references belong to different native history')
        self.public = public
        self.extra = None
        if self.table.magic == SPARSE:
            self.extra = {}
            at,n = self.table.tables['cuts']
            src = Reader(self.table.take(at,n))
            try:
                for group in range(natural(src)):
                    v = -1
                    count = natural(src)
                    require(count > 0, 'empty path class')
                    for _ in range(count):
                        v += 1+natural(src)
                        require(v < self.j and v not in self.extra and v not in public, 'invalid path-class vertex')
                        self.extra[v] = group
                src.done()
            except BaseException:
                self.table.close()
                raise

    def close(self):
        self.table.close()

    def delta(self,v):
        if v in self.public:
            return self.public[v]
        held,n = present(self.table,'hold',v)
        return self.table.digest('words',n-1) if held else ZERO

    def prove(self,db,epoch,names):
        positions, refs = {}, {}
        selectors = []
        primitive_peers = set()
        def prepare(root,visible,nav):
            if self.extra is not None and all(self.extra.get(a) == self.extra.get(b) for _,a,b in nav.values()):
                return
            children = {v:(a,b) for v,(_,a,b) in nav.items()}
            visit = [root]
            ordered = []
            while visit:
                v = visit.pop()
                positions[v] = len(positions)
                if v in visible:
                    ordered.append(v)
                    if v in children:
                        visit.extend(reversed(children[v]))
            groups = {}
            def group(v):
                if self.extra is not None:
                    return self.extra.get(v)
                if v >= self.j:
                    return None
                if v not in groups:
                    n = self.table.number('groups',v)
                    groups[v] = n-1 if n else None
                return groups[v]
            refs.update(references(ordered,visible,children,group))
        def side(x,peer,primitive):
            if self.extra is not None and self.extra.get(x) == self.extra.get(peer):
                # Common equations also work when both proper values are absolute.
                if peer >= self.j:
                    primitive_peers.add(len(selectors))
                selectors.append(1)
                if x < self.j:
                    word = self.delta(x)
                else:
                    word = primitive(x)
                return (xor(word,self.delta(peer)) if peer < self.j else word),False
            ref = refs.get(x)
            selectors.append(0 if ref is None else 1+positions[ref]-positions[peer])
            if ref is not None:
                return xor(self.delta(x),self.delta(ref)),False
            return (self.delta(x) if x < self.j else primitive(x)),False
        packet, work = emit(db,epoch,names,side=side,prepare=prepare)
        work['reference_frontiers'] = sum(x > 0 for x in selectors)-len(primitive_peers)
        work['descendant_frontiers'] = sum(x > 1 for x in selectors)
        if not any(selectors):
            return packet,work
        source = Reader(packet)
        require(source.take(6) == b'VISP1\0', 'invalid reference proof scaffold')
        program = source.take(natural(source))
        require(natural(source) == 0, 'unexpected hidden shape')
        words = source.take(len(selectors)*32)
        source.done()
        if max(selectors) > 1:
            data = b''.join(varint(0 if i in primitive_peers else n) for i,n in enumerate(selectors))
            mode, hints = 7,varint(len(data))+data
        elif all(selectors):
            mode, hints = 4,b'\1'
        else:
            flags = bytearray((len(selectors)+7)//8)
            for i,n in enumerate(selectors):
                flags[i//8] |= n << (i%8)
            mode, hints = 6,varint(len(flags))+flags
        work['reference_bytes'] = len(hints)
        return b'VISP1'+bytes([mode])+varint(len(program))+program+b'\0'+hints+words,work
