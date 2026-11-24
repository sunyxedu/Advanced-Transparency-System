"""Authenticated sparse XOR lookups against the original chronological SHA-256 tree."""

from hashlib import sha256
from struct import pack
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash, visit
from detached_graph_read import signed_link
import external_prefix_caps as caps
from first_reader_parity import raw_bit
from first_reader_parity_source import early
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_consistency
from rfc_source_batch import aligned_widths, fold


PROFILE = sha256(
    b'SPmap001|store first m record bit parities, before n0 emit no key; after n0 j=raw index, '
    b'd=ceil(bitlength(m-1)/8); first/last d raw bytes, zero-extended, offset by j mod m / m-1; '
    b'skip first coordinate in second; emit Z iff unequal old parities'
).digest()


def pair(data, m, j):
    require(type(data) is bytes and type(m) is int and m >= 2 and type(j) is int and j >= 0,
            'invalid selector')
    width = max(1, ((m-1).bit_length()+7)//8)
    a = (int.from_bytes(data[:width].ljust(width,b'\0'),'big') + j) % m
    b = (int.from_bytes(data[-width:].rjust(width,b'\0'),'big') + j) % (m-1)
    return a, b + int(b >= a)


class Blocks:
    """One original-coordinate correction per nonzero block syndrome."""

    def __init__(self, m, t):
        require(type(m) is int and type(t) is int and 1 <= t <= m, 'invalid raw probe cap')
        self.m, self.t = m, t
        self.width, self.extra = divmod(m, t)
        self.d0 = self.width - ((self.width+1).bit_length()-1)
        self.d1 = self.width+1 - ((self.width+2).bit_length()-1)
        self.bits = self.extra*self.d1 + (t-self.extra)*self.d0

    def where(self, i):
        require(type(i) is int and 0 <= i < self.m, 'bad old coordinate')
        wide = (self.width+1)*self.extra
        if i < wide:
            return i//(self.width+1)
        return self.extra + (i-wide)//self.width

    def block(self, j):
        begin = j*self.width + min(j,self.extra)
        width = self.width + int(j < self.extra)
        rank = (width+1).bit_length()-1
        advice_start = min(j,self.extra)*self.d1 + max(0,j-self.extra)*self.d0
        return begin, width, rank, advice_start

    def terms(self, selected):
        syndromes = {}
        advice = set()

        def column(j, pos):
            begin, _, rank, start = self.block(j)
            i = pos-begin
            period = (1 << rank)-1
            label = 1+i%period
            if i >= period or label & (label-1):
                bit = start+i-min(rank,i.bit_length())
                if bit in advice:
                    advice.remove(bit)
                else:
                    advice.add(bit)
            return label

        for i in selected:
            j = self.where(i)
            syndromes[j] = syndromes.get(j,0) ^ column(j,i)
        raw = []
        for j, syndrome in syndromes.items():
            if syndrome:
                begin, _, _, _ = self.block(j)
                pos = begin+syndrome-1
                raw.append(pos)
                column(j,pos)
        return tuple(raw), tuple(advice)

    def encode(self, values):
        require(len(values) == self.m and all(v in (0,1) for v in values), 'incorrect raw truth vector')
        tape = bytearray((self.bits+7)//8)
        for j in range(self.t):
            begin, width, rank, start = self.block(j)
            # labels[v] is the XOR of the pivot data bits addressed by syndrome v.
            labels = [0]*(1 << rank)
            period = len(labels)-1
            for v in range(1,len(labels)):
                bit = v & -v
                labels[v] = labels[v^bit] ^ values[begin+bit-1]
            for i in range(width):
                v = 1+i%period
                if i >= period or v & (v-1):
                    addr = start+i-min(rank,i.bit_length())
                    if labels[v] ^ values[begin+i]:
                        tape[addr//8] |= 1 << (addr%8)
        return bytes(tape)


def advice_leaf(i, data):
    return TreeHash.leaf(b'SPadv001'+pack('>QI',i,len(data))+data)


class Advice:
    """A reusable provider index over the already authorized bit evaluations."""

    def __init__(self, data, block):
        require(type(data) is bytes and type(block) is int and 0 < block < 1 << 32,
                'invalid packed advice')
        self.block = block
        self.chunks = [data[i:i+block] for i in range(0,len(data),block)]
        self.tree = Directory(TreeHash,True)
        for i, chunk in enumerate(self.chunks):
            self.tree.append_leaf(advice_leaf(i,chunk))
        self.root = self.tree.root()

    def proof(self, indices):
        needed = sorted({i//(8*self.block) for i in indices})
        frontier = bytearray()
        if needed:
            cut = self.tree.at(len(self.chunks))
            def hidden(a, n):
                h = cut.subroot(a,n)
                frontier.extend(h)
                return h
            visit(cut.n,[(j,j+1) for j in needed],hidden,lambda i: advice_leaf(i,self.chunks[i]),TreeHash.join)
        return [ [self.chunks[i] for i in needed], bytes(frontier) ]


def checked_bits(nbits, block, root, indices, proof):
    chunks, frontier = proof
    require(type(block) is int and block > 0 and type(chunks) is list
            and all(type(i) is int and 0 <= i < nbits for i in indices), 'invalid advice indices')
    ids = sorted({i//(8*block) for i in indices})
    nbytes = (nbits+7)//8
    count = (nbytes+block-1)//block
    require(len(ids) == len(chunks), 'wrong number of advice chunks')
    data = dict(zip(ids,chunks,strict=True))
    reader = Reader(frontier)
    for i, v in data.items():
        require(type(v) is bytes and len(v) == min(block,nbytes-block*i), 'wrong original advice chunk')
    if ids:
        h = visit(count,[(i,i+1) for i in ids],lambda a,n: reader.take(32),
                  lambda p: advice_leaf(p,data[p]),TreeHash.join)
        require(h == root, 'altered cached parity evaluations')
    reader.done()
    return {p: (data[p//(8*block)][(p//8)%block] >> (p%8)) & 1 for p in indices}


def header(trust, n, m, root, peaks, operator, mode, advice_root, block):
    require(type(n) is int and type(m) is int and 2 <= m <= n < 1 << 64
            and mode in ('one','two','all') and len(peaks) == n.bit_count()
            and type(block) is int and 0 < block < 1 << 32, 'bad source profile')
    return [b'SPheld01',PROFILE,trust.origin,n,m,root,peaks,*operator,mode,advice_root,block]


def enrolled(trust, n, m, raw, sig, notes, mode, block):
    require(mode in ('one','all') and type(m) is int and 2 <= m <= n,
            'expected an explicitly approved semantic enrollment')
    tree, peaks, operator = early(trust,n,raw,sig,notes)
    bits = [raw_bit(v) for v in raw[:m]]
    if mode == 'one':
        data = Blocks(m,1).encode(bits)
    else:
        packed = bytearray((m+7)//8)
        for p, value in enumerate(bits):
            packed[p//8] |= value << (p%8)
        data = bytes(packed)
    conf = header(trust,n,m,tree.at(n).root,peaks,operator,mode,Advice(data,block).root,block)
    return conf, data


def raw_only(trust, n, m, raw_root, peaks, sig, notes, block):
    operator = signed_link(trust.origin,sig,SimpleNamespace(size=n,raw=raw_root),notes)
    require(tuple(w for _,w,_ in peaks) == tuple(aligned_widths(0,n))
            and fold(tuple(h for _,_,h in peaks)) == raw_root, 'unbound earlier raw frontier')
    at = 0
    for p, w, h in peaks:
        require(p == at and type(h) is bytes and len(h) == 32, 'incorrect original raw frontier')
        at += w
    return header(trust,n,m,raw_root,peaks,operator,'two',TreeHash.empty,block)


def pin(config):
    return sha256(b'SPpin001'+caps.encode(config)).digest()


def original_proof(tree, n, positions, raw, held):
    ids = sorted(positions)
    cut = tree.at(n)
    hidden = bytearray()
    if ids:
        def missing(a, w):
            h = cut.subroot(a,w)
            if (a,w) not in held:
                hidden.extend(h)
            return h
        value = visit(n,[(p,p+1) for p in ids],missing,lambda p: TreeHash.leaf(raw[p]),TreeHash.join)
        require(value == cut.root, 'incorrect physical original-root proof')
    return [ [raw[p] for p in ids], bytes(hidden) ]


def originals(n, root, positions, packet, held):
    ids = sorted(positions)
    bodies, wire = packet
    require(type(bodies) is list and len(ids) == len(bodies) and all(type(v) is bytes for v in bodies)
            and all(type(p) is int and 0 <= p < n for p in ids), 'unexpected original row')
    data = dict(zip(ids,bodies,strict=True))
    r = Reader(wire)
    if ids:
        def missing(a, w):
            return held[a,w] if (a,w) in held else r.take(32)
        h = visit(n,[(p,p+1) for p in ids],missing,lambda p: TreeHash.leaf(data[p]),TreeHash.join)
        require(h == root, 'incorrect signed raw source record')
    r.done()
    return data


def tariff(m, mode, rows, positions):
    """Return the exact operands per marker plus the two unions for the batch."""
    require(mode in ('one','two','all'), 'unknown advice profile')
    code = Blocks(m,1) if mode == 'one' else None
    needed, raw, bits = {}, set(), set()
    for j in positions:
        selected = pair(rows[j],m,j)
        if mode == 'two':
            old, advice = selected, ()
        elif mode == 'all':
            old, advice = (), selected
        else:
            old, advice = code.terms(selected)
        needed[j] = old, advice
        raw.update(old)
        bits.update(advice)
    return needed, raw, bits


def send(conf, advice, positions, tree, rows, end, *, joint=False, only_later=False):
    n, m = conf[3:5]
    mode = conf[9]
    require(advice.root == conf[10] and advice.block == conf[11], 'wrong advice index')
    require(not only_later or (mode == 'two' and joint), 'latest-only reader requires the direct joint proof')
    held = {} if only_later else {(a,w):v for a,w,v in conf[6]}
    _, used, bits = tariff(m,mode,rows,positions)
    if joint:
        raw, frontier = original_proof(tree,end,set(positions)|used,rows,held)
        return [b'SPjoin01',raw[len(used):],raw[:len(used)],frontier,advice.proof(bits)]
    return [b'SPread01',original_proof(tree,end,positions,rows,held),
            original_proof(tree,n,used,rows,held),advice.proof(bits)]


def joint_values(m, mode, positions, end, root, packet, held):
    tag, markers, previous, frontier, aux = packet
    require(tag == b'SPjoin01' and type(markers) is list and type(previous) is list
            and len(markers) == len(positions) and all(type(v) is bytes for v in markers),
            'wrong original selector count')
    proposed = dict(zip(sorted(positions),markers,strict=True))
    needed, used, bits = tariff(m,mode,proposed,positions)
    require(len(previous) == len(used), 'wrong original data count')
    values = originals(end,root,set(positions)|used,[previous+markers,frontier],held)
    return {j:values[j] for j in positions}, needed, bits, {j:values[j] for j in used}, aux


def validate_positions(n, positions, end):
    require(type(end) is int and n < end < 1 << 64
            and all(type(j) is int and n <= j < end for j in positions)
            and len(set(positions)) == len(positions), 'invalid old single-row windows')


def assemble(positions, markers, needed, raw, advice):
    decoded = {i: raw_bit(v) for i,v in raw.items()}
    out = []
    for j in positions:
        up, pre = needed[j]
        parity = sum(decoded[k] for k in up)+sum(advice[k] for k in pre)
        out.append(((j,markers[j]),) if parity%2 else ())
    return tuple(out)


def pinned_only(n, m, positions, end, root, packet):
    """Directly answer from a current raw digest the caller has independently authenticated."""
    require(type(n) is int and type(m) is int and 2 <= m <= n, 'wrong sparse policy')
    validate_positions(n,positions,end)
    markers, needed, _, prior, aux = joint_values(m,'two',positions,end,root,packet,{})
    require(aux == [[],b''], 'unexpected semantic state for a primitive query')
    return assemble(positions,markers,needed,prior,{})


def latest_only(trust, n, m, positions, end, root, signed, packet, notes):
    """Check the later operator signature before using its raw endpoint for an ordinary query."""
    signed_link(trust.origin,signed,SimpleNamespace(size=end,raw=root),notes)
    return pinned_only(n,m,positions,end,root,packet)


def read(trust, authorized_pin, conf, positions, context, packet, notes):
    require(pin(conf) == authorized_pin and conf[:3] == [b'SPheld01',PROFILE,trust.origin],
            'wrong locally authenticated parity policy')
    n,m,old,peaks,ns,hs,mode,aroot,width = conf[3:]
    end,root,signed,raw_bridge,official_bridge = context
    validate_positions(n,positions,end)
    high = signed_link(trust.origin,signed,SimpleNamespace(size=end,raw=root),notes)
    verify_consistency(ns,high[0],hs,high[1],tuple(official_bridge))
    verify_consistency(n,end,old,root,tuple(raw_bridge))
    held = {(a,w):v for a,w,v in peaks}
    if packet[0] == b'SPjoin01':
        markers, needed, bits, prior, aux = joint_values(m,mode,positions,end,root,packet,held)
    else:
        tag,after,before,aux = packet
        require(tag == b'SPread01','wrong parity response')
        markers = originals(end,root,positions,after,held)
        needed, used, bits = tariff(m,mode,markers,positions)
        prior = originals(n,old,used,before,held)
    nbits = Blocks(m,1).bits if mode == 'one' else m if mode == 'all' else 0
    advice = checked_bits(nbits,width,aroot,bits,aux)
    return assemble(positions,markers,needed,prior,advice)
