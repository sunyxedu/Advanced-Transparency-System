"""Sparse historical successor archives with separately limited provider joins and client chain extension."""

from bisect import bisect_left
from contextlib import contextmanager
from contextvars import ContextVar
from struct import pack
from types import SimpleNamespace

from compact_snapshot_hash import get_points, put_points
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from rank_page_cover import split_size
from single_successor_index import K0, key_step, point_sections, successor, terminal
from successor_path_archive import stop


_state_blocks = ContextVar('successor_state_blocks',default=None)


@contextmanager
def memoized_states():
    """Share rolling-state reconstruction within one producer request."""
    token = _state_blocks.set({})
    try:
        yield
    finally:
        _state_blocks.reset(token)


def regular(index, extra):
    if type(extra) is not int or extra < 0:
        raise ValueError('invalid client continuation budget')
    stride = extra + 1
    selected = {(1,i) for i in range(index.term.count)}
    for k,ps in index.by_key.items():
        selected.update(stop(index,k,i) for i in range(len(ps)-stride,-1,-stride))
    return selected


def spans_for(instance, selected, extra):
    schedule = {}
    for key, required in instance.mandatory.items():
        bands = []
        for a,b in required:
            end = min(len(instance.index.by_key[key]),b+extra)
            r = next((i for i in range(b,end+1) if stop(instance.index,key,i) in selected),None)
            if r is None:
                raise ValueError('no issued successor within the reader budget')
            if bands and bands[-1][1] >= a:
                bands[-1] = bands[-1][0],max(bands[-1][1],r)
            else:
                bands.append((a,r))
        schedule[key] = bands
    return schedule


def upper_words(sizes, selected, joins):
    """Addresses above aligned chunks, independent of occurrence contents. True leaves have zero interior cost."""
    if type(joins) is not int or joins < 0:
        raise ValueError('invalid Merkle join budget')
    chunk = 1 << ((joins+1).bit_length()-1)
    blocks = {(kind,p//chunk) for kind,p in selected}
    words = set()
    for kind,i in blocks:
        n = sizes[kind]
        chunks = (n+chunk-1)//chunk
        for a,w,_ in point_sections(chunks,i):
            width = min(n,(a+w)*chunk)-a*chunk
            if width > 1:
                words.add((kind,a*chunk,width))
    return words


class Chain:
    def __init__(self,k,positions,raw,seeds,stride,work):
        self.k = k
        self.positions = positions
        self.raw = raw
        self.seeds = seeds
        self.stride = stride
        self.work = work

    def __getitem__(self, j):
        n = len(self.positions)+1
        if j < 0:
            j += n
        if not 0 <= j < n:
            raise IndexError('chain state outside source')
        self.work['state_reads'] += 1
        block,tail = divmod(j,self.stride)
        h = self.seeds[block-1] if block else K0
        if not tail:
            return h
        previous = 0
        cache = _state_blocks.get()
        if cache is not None:
            states = cache.setdefault((self,block),[])
            previous = len(states)
            if tail<=previous:
                return states[tail-1]
            if previous:
                h = states[-1]
        for i in range(j-tail+previous,j):
            p = self.positions[i]
            prev = self.positions[i-1]+1 if i else 0
            h = key_step(prev,h,p,self.raw[p])
            if cache is not None:
                states.append(h)
        self.work['chain_steps'] += tail-previous
        if cache is not None:
            self.work['session_state_words'] += tail-previous
        return h


class RebuiltTree:
    def __init__(self,n,chunk,retained,leaf,work):
        self.count = n
        self.chunk = chunk
        self.retained = retained
        self.leaf = leaf
        self.work = work

    def at(self, n):
        if n != self.count:
            raise ValueError('archive only serves its certified covering source')
        return self

    def subroot(self,a,w):
        saved = self.retained.get((a,w))
        if saved is not None:
            self.work['stored_reads'] += 1
            return saved
        if not (0 <= a < a+w <= self.count) or a//self.chunk != (a+w-1)//self.chunk:
            raise ValueError('missing authenticated upper subtree')
        return self._rebuild(a,w)

    def _rebuild(self,a,w):
        if w == 1:
            self.work['native_leaves'] += 1
            return self.leaf(a)
        cut = split_size(w)
        self.work['merkle_joins'] += 1
        return TreeHash.join(self._rebuild(a,cut),self._rebuild(a+cut,w-cut))


def catalogue(index):
    """One common occurrence catalogue. Chronological ranks and terminal IDs are recoverable from these fields."""
    data = bytearray(b'SCcoords'+pack('>QQ',len(index.rows),len(index.names)))
    for k in index.names:
        coords = put_points(index.by_key[k])
        data.extend(k.to_bytes(32,'big')+pack('>Q',len(coords))+coords)
    for p in sorted(index.raw):
        data.extend(index.raw[p])
    return bytes(data)


def open_catalogue(data, raw_count):
    reader = Reader(data)
    if reader.take(8) != b'SCcoords':
        raise ValueError('invalid posting catalogue')
    count,d = reader.number(8),reader.number(8)
    locations = {}
    names = []
    events = []
    for _ in range(d):
        k = reader.number(32)
        if names and names[-1] >= k:
            raise ValueError('out-of-order key in posting catalogue')
        names.append(k)
        field = Reader(reader.take(reader.number(8)))
        ps = tuple(get_points(field,min(count-len(events),len(data)//32),raw_count))
        field.done()
        locations[k] = ps
        events.extend((p,k) for p in ps)
    if len(events) != count:
        raise ValueError('wrong posting catalogue length')
    events.sort()
    occurrence_id = {(k,p):i for i,(p,k) in enumerate(events)}
    digests = {p:reader.take(32) for p in sorted({p for p,k in events})}
    reader.done()
    births = sorted(names,key=lambda k:(locations[k][0],k))
    heads = {k:i for i,k in enumerate(births,1)}
    after = dict(zip([None,*names],[*names,None],strict=True))
    return SimpleNamespace(rows=range(count),names=names,by_key=locations,raw=digests,
                           head_id=heads,occ_id=occurrence_id,next=after)


def encode(index,selected,joins,stride):
    if type(stride) is not int or stride < 1:
        raise ValueError('invalid chain checkpoint stride')
    trees = (index.occ.at(index.occ.count),index.term.at(index.term.count))
    sizes = index.occ.count,index.term.count
    data = bytearray(b'SCbound1'+pack('>QQQQ',*sizes,joins,stride))
    for kind in range(2):
        ids = sorted(p for t,p in selected if t==kind)
        encoded = put_points(ids) if ids else b''
        data.extend(pack('>Q',len(encoded))+encoded)
    words = upper_words(sizes,selected,joins)
    for kind,a,w in sorted(words):
        data.extend(trees[kind].subroot(a,w))
    header = len(data)-32*len(words)
    for k in index.names:
        for i in range(stride,len(index.by_key[k])+1,stride):
            data.extend(index.chains[k][i])
    return bytes(data),dict(path_words=len(words),header=header,chain_words=(len(data)-header)//32-len(words))


def decode(index,data):
    """Consume common occurrence coordinates, raw digests and key names; never access a dense Merkle or chain store."""
    reader = Reader(data)
    if reader.take(8) != b'SCbound1':
        raise ValueError('different budgeted archive')
    count,heads,joins,stride = (reader.number(8) for _ in range(4))
    if (count,heads) != (len(index.rows),len(index.names)+1) or not stride:
        raise ValueError('different occurrence source')
    selected = set()
    for kind,n in enumerate((count,heads)):
        values = Reader(reader.take(reader.number(8)))
        if values.data:
            selected.update((kind,p) for p in get_points(values,n,n))
        values.done()
    stored = {},{}
    for kind,a,w in sorted(upper_words((count,heads),selected,joins)):
        stored[kind][a,w] = reader.take(32)
    work = dict(state_reads=0,chain_steps=0,native_leaves=0,merkle_joins=0,stored_reads=0,session_state_words=0)
    histories = {}
    occurrences = [None]*count
    terminal_keys = [None]*heads
    for k in index.names:
        ps = index.by_key[k]
        seeds = [reader.take(32) for _ in range(len(ps)//stride)]
        histories[k] = Chain(k,ps,index.raw,seeds,stride,work)
        terminal_keys[index.head_id[k]] = k
        for p in ps:
            occurrences[index.occ_id[k,p]] = k,p
    reader.done()

    def occurrence(i):
        k,p = occurrences[i]
        ps = index.by_key[k]
        j = bisect_left(ps,p)
        return successor(k,p,ps[j-1]+1 if j else 0,histories[k][j])

    def head(i):
        k = terminal_keys[i]
        if k is None:
            return terminal(None,index.next[None],0,K0)
        return terminal(k,index.next[k],index.by_key[k][-1]+1,histories[k][-1])

    chunk = 1 << ((joins+1).bit_length()-1)
    occ = RebuiltTree(count,chunk,stored[0],occurrence,work)
    term = RebuiltTree(heads,chunk,stored[1],head,work)
    view = SimpleNamespace(rows=range(count),names=index.names,by_key=index.by_key,raw=index.raw,
                           head_id=index.head_id,occ_id=index.occ_id,next=index.next,chains=histories,
                           occ=occ,term=term)
    return view,selected,work
