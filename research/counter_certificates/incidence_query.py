"""Open complete original-key windows at an enrolled historical cumulative directory root."""

from bisect import bisect_left

from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from incidence_directory import Bank,Row,STACK_EMPTY,hashes,highest,key_id,level,stack_hash,top_range
from incidence_merkle import array_path,interval_cut,is_hash,opaque,read_path
from ordered_catalog_receipt import query_packet,verify_query
from packed_digit_runs import require
from vindex_cold_public import encode_increasing,decode_increasing


def question(pin,raw_size,key,lo,hi,latest):
    require(type(raw_size) is int and pin.through <= raw_size < 1 << 64 and type(lo) is int and type(hi) is int and
            0 <= lo <= hi <= raw_size and type(latest) is bool,'invalid historical raw source scope')
    return key_id(key)


def serve(provider,snap,raw_size,key,lo,hi,*,latest=False):
    k = question(snap.pin,raw_size,key,lo,hi,latest)
    if lo == hi:
        return b'',[]
    located = provider.old_slot(k,snap.epoch)
    if located is None:
        roots = [snap.birth_tree] if snap.pin.keys else []
        return encode([b'IncMiss1',query_packet(roots,key,0,1)]),[]
    j,slot = located
    below,banks = top_range(snap.top,highest(snap.pin.incidence,provider.mode),j)
    bank = banks[0]
    node,path = array_path(bank.root,bank.count,slot)
    row = node.value
    require(row.key == k and level(row.touches,provider.mode) == j,'wrong retained historical locator')
    ps = provider.positions[k]
    b = bisect_left(ps,hi,0,row.count)
    a = bisect_left(ps,lo,0,b) if not latest else b
    if latest:
        positions = ps[b-1:b] if b and ps[b-1] >= lo else []
        r = b-int(bool(positions))
    else:
        positions = ps[a:b]
        r = a
    start,end = max(0,a-1),min(row.count,b+1)
    _,opened,hidden = interval_cut(row.post,row.count,start,end)
    guards = []
    if start < r:
        guards.append(opened[0])
    if end > b:
        guards.append(opened[-1])
    lower = below.digest if below else STACK_EMPTY
    proof = [b'IncRead1',row.touches,row.count,slot,bank.count,b''.join(path),lower,[q.fields() for q in banks[1:]],
             a,encode_increasing(positions),guards,b''.join(hidden)]
    return encode(proof),positions


def read(pin,mode,raw_size,key,lo,hi,wire,records,*,latest=False):
    k = question(pin,raw_size,key,lo,hi,latest)
    require(all(type(r) is bytes for r in records),'invalid original returned bytes')
    if lo == hi:
        require(not wire and not records,'unnecessary empty-window material')
        return []
    if wire[:4] == b'IQa1':
        from incidence_query_codec import absence
        require(not records,'extra original records in absence proof')
        absence(pin,key,wire)
        return []
    if wire[:4] == b'IQp1':
        from incidence_query_codec import expand
        fields = expand(pin,mode,lo,hi,latest,wire,len(records))
    else:
        fields = decode(wire)
    if fields[0] == b'IncMiss1':
        require(len(fields) == 2 and not records and not verify_query([pin.births] if pin.keys else [],key,0,1,fields[1]),
                'incorrect genuine absence claim')
        return []
    tag,g,n,slot,size,path,below,above,a,tape,guards,siblings = fields
    require(tag == b'IncRead1' and type(g) is int and 0 < g <= pin.incidence and type(n) is int and
            g <= n <= pin.occurrences and type(size) is int and 0 < size <= pin.keys and type(a) is int and
            0 <= a <= n and type(tape) is bytes,'invalid historic posting descriptor')
    ps = decode_increasing(tape)
    require(len(ps) == len(records) and (not latest or len(ps) <= 1) and
            all(lo <= p < hi and p < pin.through for p in ps),'incorrect original positions')
    b = a if latest else a+len(ps)
    require(b <= n and (not latest or not ps or a > 0),'infeasible returned posting ranks')
    start,end = max(0,a-1),min(n,b+1)
    before = bool(a) and (not latest or not ps)
    require(len(guards) == before+int(b<n),'wrong old boundary count')
    values = list(zip(ps,[TreeHash.leaf(v) for v in records],strict=True))
    if before:
        p,h = guards[0]
        require(type(p) is int and 0 <= p < lo and is_hash(h),'missing lower raw boundary')
        values.insert(0,(p,h))
    if b < n:
        p,h = guards[-1]
        require(type(p) is int and hi <= p < pin.through and is_hash(h),'missing upper raw boundary')
        values.append((p,h))
    require(len(values) == end-start and all(x[0]<y[0] for x,y in zip(values,values[1:])),
            'overlapping or nonchronological raw cover')
    post,_,_ = interval_cut(None,n,start,end,values,hashes(siblings))
    j = level(g,mode)
    require(is_hash(below) and (j or below == STACK_EMPTY) and len(above) == highest(pin.incidence,mode)-j,
            'unrelated historical bank path')
    h = read_path(size,slot,Row(k,g,n,post).node(),hashes(path))
    current = stack_hash(j,Bank(size,opaque(h)),below)
    for e,fields in enumerate(above,j+1):
        current = stack_hash(e,Bank.open(fields),current)
    require(current == pin.banks,'wrong historical bank or posting answer')
    return list(zip(ps,records,strict=True))
