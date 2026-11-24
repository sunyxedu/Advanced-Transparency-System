"""Self-contained restricted GopherWatch proof archives and native shared-frontier transport."""

from collections import defaultdict
from functools import cache
from itertools import chain

from external_prefix_caps import decode, encode
from gopherwatch_parent_frontier import Choice, EMPTY_LABEL, ROOT, Scope, graft, h, has, label, merger, one_join, primitive
from native_parent_words import xor
from packed_digit_runs import require


class Intern:
    def __init__(self):
        self.entries, self.lookup = [], {}

    def add(self, item):
        if item not in self.lookup:
            self.lookup[item] = len(self.entries)
            self.entries.append(item)
        return self.lookup[item]


def short(t):
    return [t[0], t[1] if t == EMPTY_LABEL else t[1][:(t[0]+7)//8]]


def flags(values):
    word = sum(int(v) << i for i,v in enumerate(values))
    return word.to_bytes((word.bit_length()+7)//8,'little')


def pack_ids(values, width):
    return b''.join(v.to_bytes(width,'big') for v in values)


def unpack_ids(data, width):
    require(type(data) is bytes and width > 0 and len(data)%width == 0, 'invalid legacy native identifiers')
    return tuple(int.from_bytes(data[i:i+width],'big') for i in range(0,len(data),width))


def row_slots(keys,tapes,paths,mode):
    rows, seen, unconditional = [],defaultdict(set),set()
    for key,body,path in zip(keys,tapes,paths,strict=True):
        current = (256,h(key.encode()))
        raw = []
        if not body:
            current,_ = graft(*path[:2])
            unconditional.update(path[:2])
            raw.extend((v,None) for v in path[:2])
        for v in path[len(raw):]:
            current,_ = graft(current,v)
            seen[current].add(v)
            raw.append((v,current))
        rows.append(raw)
    both = {p for p,children in seen.items() if len(children) == 2 and not (children & unconditional)}
    return [[(1,p) if mode == 'pair' and p in both else (0,v) for v,p in row] for row in rows]


def make(keys, tapes, links, mode):
    heads = [x[0] for x in tapes]
    roots = [bytes.fromhex(s[1].split(b'\n',1)[0].decode()) for s in heads]
    scopes = [Scope(zip(keys,t[1],strict=True),r) for t,r in zip(tapes,roots,strict=True)]
    choice = Choice(scopes)
    option = one_join(scopes,choice)
    layouts, labels, positions, directory = Intern(),Intern(),Intern(),[]
    payload, changed, optional, previous = bytearray(),[],[],{}
    for scope,t in zip(scopes,tapes,strict=True):
        bodies = [v[0] for v in t[1]]
        paths = [scope.paths[k] for k in keys]
        row = []
        for body,path in zip(bodies,paths,strict=True):
            geom = tuple(labels.add(v) for v in path)
            row.append([positions.add(body),layouts.add(geom)])
        directory.append(row)
        slots = row_slots(keys,bodies,paths,mode)
        children,positive,frontier,_ = geometry(keys,bodies,paths)
        if mode in ('one','frontier'):
            paid = {(0,v) for v in frontier}
            if mode == 'one':
                for v in sorted(children.keys()-{ROOT}):
                    retain = scope.values[v] in option['literal']
                    optional.append(retain)
                    if retain:
                        paid.add((0,v))
        else:
            paid = {token for route in slots for token in route if token[0] or token[1] not in positive}
        for token in sorted(paid):
            kind,tag = token
            if kind:
                a,b = children[tag]
                digest = xor(scope.values[a],scope.values[b])
            else:
                digest = scope.values[tag]
            if token in previous:
                changed.append(previous[token] != digest)
            if previous.get(token) != digest:
                payload.extend(digest)
            previous[token] = digest
    lw = max(1,((len(labels.entries)-1).bit_length()+7)//8)
    fields = [b'GWclock1', ['direct','pair','one','frontier'].index(mode), keys, heads,
                   [t[3] for t in tapes],tapes[0][2],links,positions.entries,
                   [short(t) for t in labels.entries],[pack_ids(row,lw) for row in layouts.entries],directory,
                   bytes(payload),flags(changed),flags(optional)]
    blob = encode(fields)
    part = [len(encode(v)) for v in fields]
    physical = dict(headers_keys_and_catalogue=sum(part[:3])+len(blob)-sum(part),signed_heads_and_inclusions=part[3],
                    original_pin_and_paths=sum(part[4:6]),two_consistency_links=part[6],complete_positions=part[7],
                    native_geometry=sum(part[8:11]),bank_framed=part[11],clocks_and_admission=sum(part[12:]))
    require(sum(physical.values()) == len(blob),'wrong complete restricted archive charge')
    return blob, dict(bytes=len(blob),words=len(payload)//32,word_bytes=len(payload),labels=len(labels.entries),
        path_shapes=len(layouts.entries),posting_tapes=len(positions.entries),guards=sum(len(s.absolute) for s in scopes),
        free_known=len(choice.free),both_roots_opaque=len(option['opaque']),direct_demanded=len(choice.wanted),
        gauge_savings=choice.seeds,arc_count=sum(len(s.demands) for s in scopes),one_join_subsets=option['explored'],
        event_decisions=len(changed),literal_admission_bits=len(optional),bounded_words=len(option['literal']),physical=physical)


class Store:
    def __init__(self, blob):
        (tag,index,self.keys,self.heads,self.raw_paths,self.raw_root,self.links,tapes,ls,ps,
         tables,bank,changes,extra) = decode(blob)
        require(tag == b'GWclock1' and 0 <= index < 4 and len(tables) == len(self.heads) == 2 and len(bank)%32 == 0,
                'invalid captured native archive')
        self.mode = ['direct','pair','one','frontier'][index]
        self.rows, self.geometry, self.native = [],[],{}
        labels = [label(*v) for v in ls]
        lw = max(1,((len(labels)-1).bit_length()+7)//8)
        shapes = [[labels[i] for i in unpack_ids(row,lw)] for row in ps]
        cm,em = int.from_bytes(changes,'little'),int.from_bytes(extra,'little')
        values = iter(bank[i:i+32] for i in range(0,len(bank),32))
        prior = {}
        for e,records in enumerate(tables):
            bodies = [tapes[x] for x,_ in records]
            paths = [shapes[i] for _,i in records]
            slots = row_slots(self.keys,bodies,paths,self.mode)
            self.rows.append([(v,p,[(e,*t) for t in spec],sum(k << i for i,(k,_) in enumerate(spec)))
                              for v,p,spec in zip(bodies,paths,slots,strict=True)])
            branch,known,frontier,_ = geometry(self.keys,bodies,paths)
            self.geometry.append((branch,known))
            if self.mode in ('one','frontier'):
                paid = {(0,v) for v in frontier}
                if self.mode == 'one':
                    for v in sorted(branch.keys()-{ROOT}):
                        if em & 1:
                            paid.add((0,v))
                        em >>= 1
            else:
                paid = {x for spec in slots for x in spec if x[0] or x[1] not in known}
            for token in sorted(paid):
                change = token not in prior
                if not change:
                    change = bool(cm&1)
                    cm >>= 1
                if change:
                    value = next(values,None)
                    require(value is not None,'missing real native word')
                    prior[token] = value
                self.native[(e,*token)] = prior[token]
        require(next(values,None) is None and not cm and not em,'surplus stored native material')

    def resolver(self):
        work = {'joins':0,'xors':0,'primitive':0,'reads':0}
        @cache
        def get(token):
            if token in self.native:
                work['reads'] += 1
                return self.native[token]
            e,kind,k = token
            tree,leaves = self.geometry[e]
            require(kind == 0, 'unavailable opaque masking word')
            if k in leaves:
                work['primitive'] += 1
                return primitive(*leaves[k])[1]
            require(k in tree, 'unavailable deployed opaque subtree')
            a,b = tree[k]
            work['joins'] += 1
            return merger((a,get((e,0,a))),(b,get((e,0,b))))[0][1]
        return get,work


def geometry(keys, tapes, paths):
    children, leaf, places, guards = {}, {}, {}, {}
    def join(a,b):
        p,order = graft(a,b)
        require(children.setdefault(p,order) == order,'inconsistent proof skeleton')
        return p
    for k,row,path in zip(keys,tapes,paths,strict=True):
        tag = (256,h(k.encode()))
        if row:
            leaf[tag] = (k,row)
            current,start = tag,0
        else:
            require(len(path) >= 2 and not has(tag,path[0]) and not has(tag,path[1]),'unproven absence')
            current,start = join(path[0],path[1]),2
            require(has(tag,current),'invalid original missing-key region')
            for i in (0,1):
                guards[path[i]] = k,i
        for i in range(start,len(path)):
            other = path[i]
            places[other] = k,i
            current = join(current,other)
        require(current == ROOT,'path does not reach legacy root')
    frontier = sorted(set(chain.from_iterable(children.values()))-children.keys()-leaf.keys())
    return children,leaf,frontier,{v:guards.get(v,places.get(v)) for v in frontier}


def projection(store, choices, keys=None):
    keys = store.keys if keys is None else keys
    require(len(keys) == len(set(keys)) == len(choices) and keys, 'invalid scoped production requests')
    indices = [store.keys.index(k) for k in keys]
    labels = Intern()
    tapes, paths, words, marker = [],[],[],[]
    get,work = store.resolver()
    for i,e in zip(indices,choices,strict=True):
        raw,p,_,_ = store.rows[e][i]
        tapes.append(raw)
        paths.append([labels.add(k) for k in p])
    used = sorted(set(choices))
    for e in used:
        ids = [i for i,x in enumerate(choices) if x == e]
        _,_,frontier,place = geometry([keys[i] for i in ids],[tapes[i] for i in ids],
                                     [store.rows[e][indices[i]][1] for i in ids])
        for v in frontier:
            key,index = place[v]
            _,_,refs,mask = store.rows[e][store.keys.index(key)]
            words.append(get(refs[index]))
            marker.append(bool(mask >> index & 1))
    pool = Intern()
    offsets = [pool.add(w) for w in words]
    w = max(1,((len(pool.entries)-1).bit_length()+7)//8)
    plain = [0,b''.join(words)]
    shared = [1,b''.join(pool.entries),pack_ids(offsets,w)]
    payload = min((plain,shared),key=lambda x:len(encode(x)))
    lw = max(1,((len(labels.entries)-1).bit_length()+7)//8)
    intersections = [store.heads[i] if i in used else None for i in range(len(store.heads))]
    return [sum(e << i for i,e in enumerate(choices)),intersections,
            [tapes,[short(t) for t in labels.entries],[pack_ids(p,lw) for p in paths],payload,flags(marker)],
            store.raw_root,store.raw_paths[used[0]],store.links if len(used) > 1 else []],work


def expand(keys, evidence):
    bits,heads,projection,pin,path,links = evidence
    tapes,table,forms,payload,raw_flags = projection
    require(type(bits) is int and 0 <= bits < 1 << len(keys) and len(heads) == 2
            and len(tapes) == len(forms) == len(keys),'invalid production request assignments')
    labels = [label(*t) for t in table]
    lw = max(1,((len(labels)-1).bit_length()+7)//8)
    paths = [[labels[i] for i in unpack_ids(row,lw)] for row in forms]
    kind,raw,*rest = payload
    require(len(raw)%32 == 0,'invalid literal bank')
    base = [raw[i:i+32] for i in range(0,len(raw),32)]
    if kind == 0:
        require(not rest,'unexpected native indices')
        words = iter(base)
    else:
        require(kind == 1 and len(rest) == 1,'unknown shared words')
        width = max(1,((len(base)-1).bit_length()+7)//8)
        words = iter(base[i] for i in unpack_ids(rest[0],width))
    rows = [None]*len(keys)
    selected = [bits >> i & 1 for i in range(len(keys))]
    mask = int.from_bytes(raw_flags,'little')
    for e in sorted(set(selected)):
        ix = [i for i,v in enumerate(selected) if v == e]
        tree,known,fr,_ = geometry([keys[i] for i in ix],[tapes[i] for i in ix],[paths[i] for i in ix])
        values = {t:primitive(*spec)[1] for t,spec in known.items()}
        marked = {}
        for t in fr:
            word = next(words,None)
            require(type(word) is bytes and len(word) == 32,'missing opaque production word')
            if mask & 1:
                marked[t] = word
            else:
                values[t] = word
            mask >>= 1
        for parent,(a,b) in sorted(tree.items(),key=lambda item:-item[0][0]):
            require(not (a in marked and b in marked), 'cyclic side information')
            if a in marked:
                require(b in values,'unknown opposite authentic child')
                values[a] = xor(marked[a],values[b])
            if b in marked:
                require(a in values,'unknown opposite authentic child')
                values[b] = xor(marked[b],values[a])
            got, _ = merger((a,values[a]),(b,values[b]))
            require(got[0] == parent,'invalid exposed production branch')
            values[parent] = got[1]
        root = bytes.fromhex(heads[e][1].split(b'\n',1)[0].decode())
        require(values[ROOT] == root,'production map root differs after decoding')
        for i in ix:
            rows[i] = [tapes[i],[[n,p,values[n,p]] for n,p in paths[i]]]
    require(next(words,None) is None and mask == 0 and (not raw_flags or raw_flags[-1] != 0),
            'extraneous proof symbols')
    return [bits,heads,rows,pin,path,links]
