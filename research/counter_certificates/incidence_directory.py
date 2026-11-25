"""Cumulative keyed log snapshots with one batch update per changed key and independently checked bank moves."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass

from ct_semantic_index import key_bytes
from external_prefix_caps import decode,encode
from incidence_merkle import EMPTY,Node,array_patch,digest,hash_bytes,is_hash,opaque,ordered_slots,post_parts,posting_transition,word
from ordered_catalog_receipt import EMPTY as BIRTH_EMPTY, digest as birth_digest
from ordered_catalog_splice import leaf as born_leaf
from packed_digit_runs import require
import single_catalog_splice as birth_dictionary


STACK_EMPTY = hash_bytes(b'IncStack')
BORN_VALUE = hash_bytes(b'IncBorn1')
AVL = 'single-avl-batched'
MODES = ('frequency','fixed')


def key_id(name):
    require(key_bytes(name),'invalid source literal')
    return hash_bytes(b'IncName1',name)


def hashes(blob):
    require(type(blob) is bytes and len(blob)%32 == 0,'invalid hash word tape')
    return [blob[i:i+32] for i in range(0,len(blob),32)]


def level(g,mode):
    require(mode in MODES and type(g) is int and 0 < g < 1 << 64,'invalid touch count')
    return g.bit_length()-1 if mode == 'frequency' else 0


def highest(g,mode):
    return level(g,mode) if g else -1


@dataclass(frozen=True,slots=True)
class Row:
    key: bytes
    touches: int
    count: int
    post: Node

    def __post_init__(self):
        require(is_hash(self.key) and type(self.touches) is int and type(self.count) is int and
                0 < self.touches <= self.count < 1 << 64 and self.post is not None,'invalid original key row')

    def fields(self):
        return [self.key,self.touches,self.count,self.post.digest]

    def node(self):
        h = hash_bytes(b'IncSlot1',self.key+word(self.touches)+word(self.count)+self.post.digest)
        return Node(h,value=self)

    @classmethod
    def open(cls,fields):
        k,g,n,h = fields
        return cls(k,g,n,opaque(h))


@dataclass(frozen=True,slots=True)
class Bank:
    count: int
    root: object

    def fields(self):
        return [self.count,digest(self.root)] if self.count else []

    @classmethod
    def open(cls,data):
        if data == []:
            return EMPTY_BANK
        n,h = data
        require(type(n) is int and 0 < n < 1 << 64,'invalid live bank size')
        return cls(n,opaque(h))


EMPTY_BANK = Bank(0,None)


@dataclass(frozen=True,slots=True)
class Top:
    bank: Bank
    below: object
    digest: bytes


def stack_hash(j,bank,below):
    return hash_bytes(b'IncTier1',bytes([j])+word(bank.count)+digest(bank.root)+below)


@dataclass(frozen=True,slots=True)
class Pin:
    through: int
    occurrences: int
    incidence: int
    keys: int
    births: bytes
    banks: bytes

    def __post_init__(self):
        require(type(self.through) is int and 0 <= self.through < 1 << 64 and
                all(type(v) is int for v in (self.keys,self.incidence,self.occurrences)) and
                0 <= self.keys <= self.incidence <= self.occurrences < 1 << 64 and is_hash(self.births) and
                is_hash(self.banks) and bool(self.keys) == bool(self.occurrences) == bool(self.through),
                'invalid cumulative directory pin')

    def fields(self):
        return [self.through,self.occurrences,self.incidence,self.keys,self.births,self.banks]

    def seal(self,mode):
        require(mode in MODES,'unknown cumulative encoding')
        return hash_bytes(b'IncHead1',encode([mode,*self.fields()]))


GENESIS = Pin(0,0,0,0,BIRTH_EMPTY,STACK_EMPTY)


@dataclass(frozen=True,slots=True)
class Snapshot:
    pin: Pin
    birth_tree: object
    top: object
    epoch: int


def top_range(top,high,low):
    result = []
    for _ in range(high,low-1,-1):
        require(top is not None,'missing retained bank descriptor')
        result.append(top.bank)
        top = top.below
    return top,result[::-1]


def fold_top(begin,banks,lower=None,lower_hash=STACK_EMPTY):
    top,h = lower,lower_hash
    for j,b in enumerate(banks,begin):
        h = stack_hash(j,b,h)
        top = Top(b,top,h)
    return top,h


def classify(source):
    groups = []
    prev = None
    for name,values in source:
        require(prev is None or prev < name,'source names must be distinct and in canonical order')
        previous = -1
        require(values,'empty input group')
        for p,h in values:
            require(type(p) is int and previous < p < 1 << 64 and is_hash(h),'invalid original posting')
            previous = p
        groups.append((name,key_id(name),values))
        prev = name
    require(len({k for _,k,_ in groups}) == len(groups),'aliased source key identifiers')
    return groups


def patch_banks(pin,total,mode,old_rows,incoming,stay,depart,seen_ids,*,owner=None,evidence=None):
    """Check the old array slots, compact promotions and authenticate the cumulative bank spine."""
    make = owner is not None
    changed = old_rows.keys()|incoming.keys()
    old_high,new_high = highest(pin.incidence,mode),highest(total,mode)
    if not changed:
        require(owner is not None or evidence == [],'surplus bank updates for unchanged slots')
        above = [EMPTY_BANK]*(new_high-old_high)
        top,h = fold_top(old_high+1,above,owner.snap.top if owner else None,pin.banks)
        return top,h,{},[],dict(donors=0,marked_slots=0,bank_hash_joins=0,bank_side_hashes=0,spine_hashes=len(above))
    low = min(changed)
    if make:
        lower,bank_list = top_range(owner.snap.top,old_high,low)
        below_hash = lower.digest if lower is not None else STACK_EMPTY
        descriptors = [b.fields() for b in bank_list]
        bank_wires = []
    else:
        below_hash,descriptors,bank_wires = evidence
        require(is_hash(below_hash) and (low != 0 or below_hash == STACK_EMPTY) and
                len(descriptors) == max(0,old_high-low+1),'incorrect old frequency fringe')
        lower = None
        bank_list = [Bank.open(d) for d in descriptors]
    _,check = fold_top(low,bank_list,lower,below_hash)
    require(check == pin.banks,'frequency banks do not open the held starting root')
    bank_list.extend([EMPTY_BANK]*(new_high-low+1-len(bank_list)))
    cut_no = donors = bank_joins = array_sides = slots = 0
    patches = {}
    for j in range(low,new_high+1):
        if j not in changed:
            continue
        bank = bank_list[j-low]
        original = old_rows[j]
        deleted = depart[j]
        require(all(i < bank.count for i in original),'source key claims a nonexisting position')
        stop = bank.count-len(deleted)
        holes = ordered_slots({i for i in deleted if i < stop},bank.count)
        tail = [i for i in range(stop,bank.count) if i not in deleted]
        require(len(holes) == len(tail),'invalid compacting donor set')
        if make:
            carried = []
        else:
            require(cut_no < len(bank_wires),'missing original bank proof')
            carries,side_tape = bank_wires[cut_no]
            carried = iter(carries)
        replacement = {i:v for i,v in stay[j].items() if i < stop}
        for hole,slot in zip(holes,tail,strict=True):
            if slot not in original:
                if make:
                    donor = owner.physical[j][slot]
                    carried.append(donor.fields())
                else:
                    donor = Row.open(next(carried))
                require(level(donor.touches,mode) == j and donor.key not in seen_ids,'unrelated or already charged bank donor')
                original[slot] = donor
            replacement[hole] = stay[j].get(slot,original[slot])
        for i,row in enumerate(incoming[j],stop):
            replacement[i] = row
        new_count = stop+len(incoming[j])
        before = {i:row.node() for i,row in original.items()}
        after = {i:row.node() for i,row in replacement.items()}
        if make:
            a,b,sides,joins = array_patch(bank.count,new_count,before,after,root=bank.root)
            bank_wires.append([carried,b''.join(sides)])
        else:
            marker = object()
            require(next(carried,marker) is marker,'unused old donor data')
            sides = hashes(side_tape)
            a,b,_,joins = array_patch(bank.count,new_count,before,after,proof=sides)
        require(digest(a) == digest(bank.root),'packed changes do not open their old bank')
        bank_list[j-low] = Bank(new_count,b)
        patches[j] = (new_count,replacement)
        cut_no += 1
        donors += len(holes)
        slots += len(before.keys()|after.keys())
        bank_joins += joins
        array_sides += len(sides)
    require(cut_no == len(bank_wires),'extra packed bank proof')
    top,top_hash = fold_top(low,bank_list,lower,below_hash)
    cost = dict(donors=donors,marked_slots=slots,bank_hash_joins=bank_joins,bank_side_hashes=array_sides,
                spine_hashes=len(bank_list)+len(descriptors))
    return top,top_hash,patches,[below_hash,descriptors,bank_wires],cost


def epoch(pin,source,mode,*,owner=None,wire=None):
    """Return a proposed or verified snapshot; private state is changed only after a successful publication."""
    require(mode in MODES and ((owner is None) != (wire is None)),'expected one cumulative update role')
    make = owner is not None
    groups = classify(source)
    if not groups:
        require(make or wire == b'','unnecessary empty-epoch proof')
        return pin,(owner.snap.birth_tree,owner.snap.top,{}) if make else None,b'',{}
    if make:
        actions = []
    else:
        tag,actions,birth_wire,below_hash,descriptors,bank_wires = decode(wire)
        require(tag == b'IncUpd01' and len(actions) == len(groups),'unrelated update envelope')
    old_rows,incoming = defaultdict(dict),defaultdict(list)
    stay,depart = defaultdict(dict),defaultdict(set)
    new_names = []
    seen_ids = set()
    new_occ = post_joins = post_opened = 0
    through = pin.through
    for ix,(name,k,values) in enumerate(groups):
        require(values[0][0] >= pin.through,'source ordinals overlap a previously issued prefix')
        through = max(through,values[-1][0]+1)
        if make:
            address = owner.where.get(k)
            if address is None:
                action,pieces = None,[]
            else:
                j,idx = address
                row = owner.physical[j][idx]
                require(row.key == k,'incorrect private key locator')
                pieces = post_parts(row.post,row.count,len(values))
                action = [idx,row.touches,row.count,b''.join(v.digest for v in pieces)]
            actions.append(action)
        else:
            action = actions[ix]
            pieces = [] if action is None else [opaque(h) for h in hashes(action[3])]
        if action is None:
            g = n = 0
            j = None
            new_names.append(born_leaf(name,0,BORN_VALUE))
        else:
            idx,g,n,_ = action
            j = level(g,mode)
            require(type(idx) is int and idx >= 0 and idx not in old_rows[j] and type(n) is int and
                    g <= pin.incidence and g <= n <= pin.occurrences,
                    'duplicate or invalid old key location')
        old,post,work = posting_transition(n,values,pieces)
        new = Row(k,g+1,n+len(values),post)
        target = level(g+1,mode)
        if action is not None:
            old_rows[j][idx] = Row(k,g,n,old)
        if action is None or j != target:
            incoming[target].append(new)
            if action is not None:
                depart[j].add(idx)
        else:
            stay[j][idx] = new
        seen_ids.add(k)
        new_occ += len(values)
        post_joins += work
        post_opened += len(pieces)
    old_birth = [pin.births] if pin.keys else []
    if make:
        old_tree = [owner.snap.birth_tree] if pin.keys else []
        trees,birth_wire,bprice = birth_dictionary.publish(old_tree,new_names,AVL)
        birth_root = trees[0] if trees else None
        birth_pin,birth_joins = birth_digest(birth_root),bprice['joins']
    else:
        bs,birth_joins = birth_dictionary.verify(pin.keys,old_birth,new_names,birth_wire,AVL)
        birth_pin = bs[0] if bs else BIRTH_EMPTY
        birth_root = None
    total = pin.incidence+len(groups)
    evidence = None if make else [below_hash,descriptors,bank_wires]
    top,top_hash,patches,evidence,bank_cost = patch_banks(pin,total,mode,old_rows,incoming,stay,depart,seen_ids,
                                                        owner=owner,evidence=evidence)
    out = Pin(through,pin.occurrences+new_occ,total,pin.keys+len(new_names),birth_pin,top_hash)
    packet = encode([b'IncUpd01',actions,birth_wire,*evidence]) if make else wire
    cost = dict(groups=len(groups),births=len(new_names),occurrences=new_occ,birth_joins=birth_joins,
                posting_hash_joins=post_joins,old_posting_pieces=post_opened,**bank_cost)
    return out,(birth_root,top,patches) if make else None,packet,cost


class Publisher:
    def __init__(self,mode='frequency'):
        require(mode in MODES,'unknown bank schedule')
        self.mode = mode
        self.snap = Snapshot(GENESIS,None,None,0)
        self.where = {}
        self.physical = defaultdict(list)
        self.moves = defaultdict(list)
        self.positions = defaultdict(list)

    def append(self,source):
        source = list(source)
        pin,state,wire,cost = epoch(self.snap.pin,source,self.mode,owner=self)
        births,top,patches = state
        e = self.snap.epoch+1
        self._install(patches,source,e)
        self.snap = Snapshot(pin,births,top,e)
        return self.snap,wire,cost

    def _install(self,patches,source,e):
        for j,(new_count,rows) in patches.items():
            bank = self.physical[j]
            if new_count < len(bank):
                del bank[new_count:]
            else:
                bank.extend([None]*(new_count-len(bank)))
            for i,row in rows.items():
                bank[i] = row
                if self.where.get(row.key) != (j,i):
                    self.where[row.key] = (j,i)
                    self.moves[row.key].append((e,j,i))
        for name,values in source:
            self.positions[key_id(name)].extend(p for p,_ in values)

    def old_slot(self,k,e):
        changes = self.moves.get(k,())
        i = bisect_right(changes,e,key=lambda row:row[0])-1
        return changes[i][1:] if i >= 0 else None


def check_update(pin,source,mode,wire,claimed=None):
    result,_,_,cost = epoch(pin,source,mode,wire=wire)
    require(claimed is None or result == claimed,'different proposed cumulative snapshot')
    return result,cost
