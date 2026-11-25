"""Compact old-root openings using the already registered population, empty banks and returned source bodies."""

from catalog_returned_runs import positions,unpositions,produce,receive
from compact_manifest_projection import natural
from ct_semantic_index import varint
from external_prefix_caps import decode,encode
from incidence_directory import EMPTY_BANK,STACK_EMPTY,highest,level,stack_hash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_cold_public import decode_increasing,encode_increasing


PRESENT = b'IQp1'
ABSENT = b'IQa1'


def lower_empty(j):
    pin = STACK_EMPTY
    for i in range(j):
        pin = stack_hash(i,EMPTY_BANK,pin)
    return pin


def path_length(n,i):
    require(type(n) is int and type(i) is int and 0 <= i < n < 1 << 64,'invalid compact bank location')
    length = 0
    while n > 1:
        k = split_size(n)
        if i < k:
            n = k
        else:
            n,i = n-k,i-k
        length += 1
    return length


def pack(pin,mode,lo,hi,last,fields):
    _,g,n,slot,size,path,below,above,a,tape,guards,sides = fields
    j = level(g,mode)
    upper_count = sum(b[0] for b in above if b)
    no_lower = below == lower_empty(j) and size+upper_count == pin.keys
    reverse = n-a < a
    ps = decode_increasing(tape)
    which,position_data = positions(ps,lo,hi)
    flags = which | int(g == 1)<<2 | int(n == g)<<3 | int(no_lower)<<4 | int(reverse)<<5
    out = bytearray(PRESENT+bytes([flags]))
    if g != 1:
        out.extend(varint(g))
    if n != g:
        out.extend(varint(n-g))
    if above:
        mask = sum(1 << i for i,b in enumerate(above) if b)
        out.extend(varint(mask))
        for item in above:
            if item:
                count,h = item
                out.extend(varint(count)+h)
    if no_lower:
        require(size+upper_count == pin.keys,'inconsistent empty-prefix key count')
    else:
        out.extend(varint(size)+below)
    if size != 1:
        out.extend(varint(slot))
    out.extend(varint(n-a if reverse else a))
    if ps:
        out.extend(varint(len(position_data))+position_data)
    before = a>0 and (not last or not ps)
    for i,(p,h) in enumerate(guards):
        out.extend(varint(lo-1-p if before and i == 0 else p-hi)+h)
    out.extend(path+sides)
    return bytes(out)


def expand(pin,mode,lo,hi,last,blob,returned):
    cur = Reader(blob)
    require(cur.take(4) == PRESENT,'wrong compact bank family')
    flags = cur.number(1)
    which = flags & 3
    require(flags < 64 and which < 3,'invalid compact bank flags')
    g = 1 if flags & 4 else natural(cur)
    n = g if flags & 8 else g+natural(cur)
    require(0 < g <= pin.incidence and g <= n <= pin.occurrences,'wrong historical counts')
    j,high = level(g,mode),highest(pin.incidence,mode)
    mask = natural(cur) if high>j else 0
    require(mask < 1 << (high-j),'bank mask exceeds the registered calendar')
    above = [[natural(cur),cur.take(32)] if mask >> i & 1 else [] for i in range(high-j)]
    if flags & 16:
        size = pin.keys-sum(b[0] for b in above if b)
        below = lower_empty(j)
    else:
        size,below = natural(cur),cur.take(32)
    require(1 <= size <= pin.keys,'invalid original key population')
    slot = natural(cur) if size != 1 else 0
    a = natural(cur)
    if flags & 32:
        a = n-a
    require(0 <= a <= n and (not last or returned <= 1),'invalid historic window rank')
    if returned:
        ps = unpositions(which,cur.take(natural(cur)),lo,hi,returned)
    else:
        require(which == 0,'superfluous empty position coding')
        ps = []
    b = a if last else a+returned
    require(0 <= b <= n,'too many returned posting rows')
    guards = []
    if a>0 and (not last or not ps):
        guards.append([lo-1-natural(cur),cur.take(32)])
    if b < n:
        guards.append([hi+natural(cur),cur.take(32)])
    path = cur.take(32*path_length(size,slot))
    return [b'IncRead1',g,n,slot,size,path,below,above,a,encode_increasing(ps),guards,cur.take(len(cur.data)-cur.at)]


def alternatives(owner,snap,k,lo,hi,last,original):
    if not original:
        return [('empty',b'')]
    fields = decode(original)
    if fields[0] == b'IncMiss1':
        roots = [snap.birth_tree] if snap.pin.keys else []
        specific = ABSENT+produce(roots,k,0,1,False,[],'birth')
    else:
        specific = pack(snap.pin,owner.mode,lo,hi,last,fields)
    return [('standard',original),('compact',specific)]


def absence(pin,k,blob):
    require(receive([pin.births] if pin.keys else [],k,0,1,False,blob[4:],[]) == [],
            'not an authorized exclusion')
