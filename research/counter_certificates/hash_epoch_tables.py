"""Native hash pages, sorted slot lifetimes, and all of a window's original column roots."""

from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256
from struct import pack, unpack

from historical_point_vector import Pin
from packed_digit_runs import require
from vindex_history import digest, uint


def h(tag, *parts):
    return sha256(tag+b''.join(parts)).digest()


def pair(left, right):
    return h(b'MEpair01', left, right)


def scope(suite, level, page, base):
    require(suite.group is None and 1 <= level <= suite.depth and uint(page) and uint(base) and base % suite.radix == 0,
            'invalid native hash window')
    return h(b'MEscope1',suite.context,pack('>BIQQ',level,suite.radix,page,base))


def column(version, root):
    return pack('>Q',version)+root


def edit(digit, version, pin):
    return pack('>IQ',digit,version)+pin.encoding()


def life(digit, start, stop, pin):
    return pack('>IQQ',digit,start,stop)+pin.encoding()


def parse_life(value):
    require(type(value) is bytes and len(value) == 60, 'malformed native slot lifetime')
    digit, start, end, ver = unpack('>IQQQ',value[:28])
    return digit, start, end, Pin(ver,value[28:])


def parse_edit(value):
    require(type(value) is bytes and len(value) == 52, 'malformed native slot change')
    digit, time, version = unpack('>IQQ',value[:20])
    return digit,time,Pin(version,value[20:])


def valid_child(level, value):
    require(isinstance(value,Pin) and uint(value.version) and digest(value.root) and (level > 1 or value.version == 0),
            'incorrect native child pin')


class Table:
    def __init__(self, domain, kind, rows):
        require(digest(domain) and kind in (b'R',b'D',b'U'), 'invalid hash table context')
        self.rows = tuple(rows)
        self.tag = h(b'MEtype01',domain,kind)
        n = len(self.rows)
        self.width = 1 << (max(1,n)-1).bit_length()
        padding = h(b'MEempty1',self.tag)
        self.tree = [padding]*(2*self.width)
        for i, value in enumerate(self.rows):
            self.tree[self.width+i] = h(b'MEleaf01',self.tag,value)
        for i in range(self.width-1,0,-1):
            self.tree[i] = pair(self.tree[2*i],self.tree[2*i+1])
        self.root = h(b'MEroot01',self.tag,pack('>Q',n),self.tree[1])

    def path(self, i):
        require(uint(i) and i < len(self.rows), 'unknown epoch table position')
        node, path = self.width+i, []
        while node > 1:
            path.append(self.tree[node^1]); node //= 2
        return path


def verify_path(domain, kind, n, index, value, path, root):
    require(uint(n) and uint(index) and index < n and type(path) is list and len(path) == (n-1).bit_length()
            and all(map(digest,path)) and type(value) is bytes, 'incorrect epoch table path')
    tag = h(b'MEtype01',domain,kind)
    node = h(b'MEleaf01',tag,value)
    for sibling in path:
        node = pair(sibling,node) if index&1 else pair(node,sibling)
        index //= 2
    require(h(b'MEroot01',tag,pack('>Q',n),node) == root, 'epoch table differs from its certificate')


@dataclass(frozen=True, slots=True)
class Descriptor:
    start: int
    stop: int
    before: bytes
    after: bytes
    columns: bytes
    rows: bytes

    def wire(self):
        return pack('>QQ',self.start,self.stop)+self.before+self.after+self.columns+self.rows

    @classmethod
    def parse(cls, value):
        require(type(value) is bytes and len(value) == 144, 'invalid epoch descriptor')
        a, b = unpack('>QQ',value[:16])
        require(a <= b,'invalid epoch endpoints')
        return cls(a,b,value[16:48],value[48:80],value[80:112],value[112:144])


class Contents:
    def __init__(self, domain, start, stop, before, after, columns, rows, kind):
        self.domain, self.kind = domain, kind
        self.columns, self.rows = Table(domain,b'R',columns), Table(domain,kind,rows)
        self.desc = Descriptor(start,stop,before,after,self.columns.root,self.rows.root)
        self.by_slot = {}
        if kind == b'D':
            for i, value in enumerate(self.rows.rows):
                slot, born, _, _ = parse_life(value)
                self.by_slot.setdefault(slot,[]).append((born,i))

    def opening(self, pin, digit):
        d = self.desc
        require(d.start < pin.version <= d.stop and self.kind == b'D' and digit in self.by_slot,
                'time or slot outside compiled epoch')
        t = pin.version-d.start-1
        require(self.columns.rows[t] == column(pin.version,pin.root), 'different old page root')
        starts = self.by_slot[digit]
        j = bisect_right(starts,(pin.version,len(self.rows.rows)))-1
        i = starts[j][1]
        value = self.rows.rows[i]
        _, born, death, child = parse_life(value)
        require(born <= pin.version and (not death or pin.version < death), 'wrong compiled interval')
        return child,[self.columns.path(t),i,value,self.rows.path(i)]


def check_point(domain, radix, level, desc, pin, digit, opening):
    """The caller verifies the cap for (domain,desc). The two paths tie the value to pin itself."""
    require(isinstance(desc,Descriptor) and 0 <= digit < radix and desc.start < pin.version <= desc.stop
            and desc.stop-desc.start <= radix and type(opening) is list and len(opening) == 4, 'invalid old page query')
    cols, idx, row, rows = opening
    n = desc.stop-desc.start
    verify_path(domain,b'R',n,pin.version-desc.start-1,column(pin.version,pin.root),cols,desc.columns)
    verify_path(domain,b'D',radix+n,idx,row,rows,desc.rows)
    slot, start, stop, child = parse_life(row)
    valid_child(level,child)
    require(slot == digit and start <= pin.version and (not stop or pin.version < stop), 'incorrect historical slot')
    return child


def base(suite, level, domain, start, cells):
    require(start % suite.radix == 0 and len(cells) == suite.radix, 'wrong epoch base')
    for cell in cells: valid_child(level,cell)
    layer = [suite.label(level,i,v) for i,v in enumerate(cells)]
    while len(layer)>1:
        layer = [suite.join(layer[j],layer[j+1]) for j in range(0,len(layer),2)]
    return Contents(domain,start,start,layer[0],layer[0],[],
                    [life(i,start,0,value) for i,value in enumerate(cells)],b'D')


def micro(suite, level, domain, start, old, updates):
    require(digest(old) and uint(start) and 0 < len(updates) <= suite.radix and
            start//suite.radix == (start+len(updates)-1)//suite.radix, 'micro crosses the epoch')
    root, columns, changes = old, [], []
    for t, (digit,previous,value,path) in enumerate(updates,start+1):
        require(uint(digit) and digit < suite.radix, 'invalid changed slot')
        valid_child(level,previous); valid_child(level,value)
        require(suite.local_root(digit,suite.label(level,digit,previous),path) == root, 'incorrect old native hash page')
        root = suite.local_root(digit,suite.label(level,digit,value),path)
        columns.append(column(t,root)); changes.append(edit(digit,t,value))
    return Contents(domain,start,start+len(updates),old,root,columns,sorted(changes),b'U')


def merge(domain, radix, prior, delta):
    a,b = prior.desc,delta.desc
    require(prior.domain == domain == delta.domain and prior.kind == b'D' and delta.kind == b'U'
            and a.stop == b.start and a.after == b.before and a.start % radix == 0
            and a.start <= a.stop < b.stop <= a.start+radix, 'nonconsecutive hash page inputs')
    old, changes = prior.rows.rows,delta.rows.rows
    require(len(old) == radix+a.stop-a.start and len(changes) == b.stop-b.start, 'incorrect merge sizes')
    result = merge_lifetimes(radix, a.start, b.start, b.stop, old, changes)
    return Contents(domain,a.start,b.stop,a.before,b.after,prior.columns.rows+delta.columns.rows,result,b'D')


def merge_lifetimes(radix, base_version, prior_version, final_version, old, changes):
    result = []
    i = j = 0
    for digit in range(radix):
        current = None
        while i < len(old) and int.from_bytes(old[i][:4],'big') == digit:
            _, born, end, value = parse_life(old[i]); i += 1
            if current is None:
                require(born == base_version,'missing base slot')
            else:
                require(current[1] == born and current[0] < born, 'inconsistent old lifetimes')
                result.append(life(digit,*current))
            current = born,end,value
        require(current is not None and current[1] == 0, 'missing terminal slot interval')
        born, _, value = current
        while j < len(changes) and int.from_bytes(changes[j][:4],'big') == digit:
            _, v, next_value = parse_edit(changes[j]); j += 1
            require(prior_version < v <= final_version and born < v, 'unordered new slot changes')
            result.append(life(digit,born,v,value)); born,value = v,next_value
        result.append(life(digit,born,0,value))
    require(i == len(old) and j == len(changes),'unknown extra slot')
    return result
