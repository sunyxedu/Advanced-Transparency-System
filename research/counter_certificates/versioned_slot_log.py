"""Join an authenticated unit-version directory to immutable wide rows under an original raw checkpoint."""

from bisect import bisect_right
from dataclasses import dataclass,replace
from hashlib import sha256
from struct import unpack

import buffered_slot_versions as slots
from check_known_gap_history import History,KnownGapMap
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash,visit
import external_prefix_caps as caps
import nested_postings as posting
import nested_terminal as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_consistency,verify_inclusion
import rfc_source_batch as rfc
from vindex_history import digest,uint
from word_trie_locator import WordTrie


def key_bytes(k):
    return None if k is None else k.to_bytes(32,"big")


def key_value(raw):
    require(raw is None or digest(raw),"incorrect routed key width")
    return None if raw is None else int.from_bytes(raw,"big")


def ref_read(v):
    require(type(v) is bytes and len(v)==56,"invalid occurrence reference")
    ref = posting.Ref(*unpack(">QQQ",v[:24]),v[24:])
    ref.encode()
    return ref


def item_read(v):
    require(type(v) is bytes and len(v)==100,"invalid terminal item")
    item = terminal.Item(*unpack(">QI",v[:12]),ref_read(v[12:68]),v[68:])
    item.encode()
    return item


@dataclass(frozen=True,slots=True)
class Row:
    slot: int
    version: int
    key: int | None
    successor: int | None
    head: terminal.Item | None

    def wire(self):
        return caps.encode([self.slot,self.version,key_bytes(self.key),key_bytes(self.successor),
                            self.head.encode() if self.head else None])

    @classmethod
    def parse(cls,blob,cut):
        v = caps.decode(blob)
        require(type(v) is list and len(v)==5 and uint(v[0]) and v[0]<cut.used and
                uint(v[1]) and 0<v[1]<=cut.row_count,"invalid immutable row identity")
        key,succ = key_value(v[2]),key_value(v[3])
        head = item_read(v[4]) if v[4] is not None else None
        require((v[0]==0)==(key is None)==(head is None) and (key is None or succ is None or key<succ)
                and (head is None or head.ref.last < cut.size),"bad immutable row contents")
        return cls(v[0],v[1],key,succ,head)


@dataclass(frozen=True,slots=True)
class Cut:
    size: int
    raw: bytes
    used: int
    row_count: int
    row_root: bytes
    index: slots.Pin
    continuation: bytes

    def wire(self,ctx):
        return caps.encode([b"SVLOG001",ctx,self.size,self.raw,self.used,self.row_count,self.row_root,
                            self.index.encode(),self.continuation])


class Profile:
    def __init__(self,origin,policy,initial_vm,*,bits=3,depth=3,capacity=32,source_identity=None):
        require(type(origin) is bytes and digest(policy) and digest(initial_vm),"invalid source configuration")
        self.policy,self.initial_vm = policy,initial_vm
        require(source_identity is None or digest(source_identity),"invalid source image identity")
        domain = caps.hashed(b"SVSRC001",origin,policy,initial_vm,source_identity or b"")
        self.directory = slots.Profile(domain,bits,depth,capacity,8)
        self.ctx = self.directory.context
        self.suite = self.ctx

    def row_leaf(self,body):
        return TreeHash.leaf(b"SVROW001"+self.ctx+body)

    def read_rows(self,old,leaves,opaque):
        require(type(opaque) is list and all(map(digest,opaque)),"malformed old row proof")
        if not leaves:
            require(not opaque,"unnecessary old-row siblings")
            return
        cur = iter(opaque)
        def outside(_start,_size):
            x = next(cur,None)
            require(x is not None,"missing row subtree")
            return x
        root = visit(old.row_count,[(i,i+1) for i in sorted(leaves)],outside,leaves.__getitem__,TreeHash.join)
        require(next(cur,None) is None and root==old.row_root,"different immutable row history")

    def extend_rows(self,old,rows,peaks):
        return joined_rows(self,old,rows,peaks)

    def read_row(self,cut,ordinal,leaf,path):
        verify_inclusion(cut.row_count,ordinal,leaf,cut.row_root,tuple(path))

    def read_versions(self,pin,ids,packet):
        return slots.read_many(self.directory,pin,ids,packet)

    def read_version(self,pin,slot,packet):
        return slots.read(self.directory,pin,slot,packet)

    def change_version(self,pin,slot,packet):
        return slots.transition(self.directory,pin,slot,1,packet)

    def valid(self,cp):
        require(type(cp) is Cut and uint(cp.size) and uint(cp.used) and 1 <= cp.used <= self.directory.limit
                and uint(cp.row_count) and cp.used <= cp.row_count and cp.row_count == cp.index.updates
                and all(map(digest,(cp.raw,cp.row_root,cp.continuation))),"invalid slot log checkpoint")
        self.directory.checked_pin(cp.index)

    def genesis(self):
        index = slots.Archive(self.directory)
        index.append(0)
        return Cut(0,TreeHash.empty,1,1,self.row_leaf(Row(0,1,None,None,None).wire()),index.pin,self.initial_vm)


@dataclass(frozen=True,slots=True)
class SourceFrame:
    """A public input to the directory relation. The enclosing service verifies the mapper execution."""
    before: bytes
    after: bytes
    journal: bytes


def manifest_rows(p,old,frame,inputs):
    require(type(frame) is SourceFrame and frame.before == old.continuation and digest(frame.after)
            and type(inputs) is list and len(inputs)==3,"incorrect source continuation or manifest")
    n,forest,body = inputs
    require(type(n) is int and 0 < n <= 1 << 20 and old.size+n < 1 << 64 and type(forest) is list
            and all(map(digest,forest)) and len(forest)==len(rfc.aligned_widths(old.size,old.size+n))
            and type(body) is list,"invalid source sizes or forest")
    rows = []
    for entry in body:
        require(type(entry) is list and len(entry)==2 and digest(entry[0]),"invalid full source key")
        rows.append((int.from_bytes(entry[0],"big"),ref_read(entry[1])))
    require(len({k for k,_ in rows})==len(rows),"repeated routed source key")
    m = manifest.Manifest(p.policy,old.size,n,tuple(forest),tuple(rows),True)
    require(m.statement() == frame.journal,"rows differ from the independently checked source")
    return m


def row_frontier(tree,n,indices):
    if not indices: return []
    cut = tree.at(n)
    proof = []
    def opaque(start,size):
        proof.append(cut.subroot(start,size))
    visit(n,[(i,i+1) for i in indices],opaque,lambda _:None,lambda _l,_r:None)
    return proof


def check_immutable_rows(p,old,openings,opaque,versions):
    require(type(openings) is list,"malformed previous rows")
    leaves,claims = {},{}
    for entry in openings:
        require(type(entry) is list and len(entry)==2 and uint(entry[0]) and entry[0]<old.row_count,"invalid row ordinal")
        i,blob = entry
        row = Row.parse(blob,old)
        require(i not in leaves and row.slot not in claims and versions.get(row.slot)==row.version,"wrong or repeated slot version")
        leaves[i] = p.row_leaf(blob)
        claims[row.slot] = row
    require(claims.keys()==versions.keys(),"incomplete slot/row join")
    p.read_rows(old,leaves,opaque)
    return claims


def derive(old,refs,known,advance):
    """A disjoint old gap is opened once even when many new keys enter that gap."""
    order = sorted(((-1 if r.key is None else r.key,r) for r in known.values()),key=lambda e:e[0])
    keys = [key for key,_ in order]
    require(len(set(keys))==len(keys),"duplicate old key definitions")
    changed,seen,gaps = {},set(),{}
    used = old.used
    for key,ref in sorted(refs,key=lambda entry:entry[0]):
        j = bisect_right(keys,key)-1
        require(j>=0,"missing old row or predecessor")
        prev = order[j][1]
        seen.add(prev.slot)
        if prev.key == key:
            slot,version,prior = prev.slot,prev.version+1,prev.head
        else:
            require(prev.successor is None or key < prev.successor,"old row does not certify this gap")
            slot,version,prior = used,1,None
            used += 1
            gaps.setdefault(prev.slot,[]).append(slot)
        head = advance(key,slot,prior,ref)
        changed[slot] = Row(slot,version,key,prev.successor,head)
    require(seen == set(known),"unused old assignment")
    for slot,added in gaps.items():
        old_pred = known[slot]
        pred = changed.get(slot,replace(old_pred,version=old_pred.version+1))
        changed[slot] = replace(pred,successor=changed[added[0]].key)
        for left,right in zip(added,added[1:]):
            changed[left] = replace(changed[left],successor=changed[right].key)
    return used,[changed[i] for i in sorted(changed)]


def joined_rows(p,old,rows,peaks):
    require(type(peaks) is list and all(map(digest,peaks)) and len(peaks)==old.row_count.bit_count()
            and rfc.fold(peaks)==old.row_root,"bad starting row peaks")
    stack = list(zip(rfc.aligned_widths(0,old.row_count),peaks,strict=True))
    for row in rows:
        rfc.push_aligned(stack,1,p.row_leaf(row.wire()))
    return rfc.fold(tuple(h for _,h in stack))


def verify_emissions(p,old,frame,packet):
    p.valid(old)
    v = caps.decode(packet)
    require(type(v) is list and len(v)==9,"incorrect slot log update packet")
    source,raw_peaks,ids,map_proof,rows,opaque,extensions,row_peaks,changes = v
    m = manifest_rows(p,old,frame,source)
    require(type(raw_peaks) is list and type(ids) is list and all(uint(i) and i<old.used for i in ids)
            and type(extensions) is list and type(changes) is list,"incorrect source/slot openings")
    raw = rfc.append(old.size,old.raw,tuple(raw_peaks),m.count,rfc.phase(old.size,m.count),m.roots)
    versions = p.read_versions(old.index,ids,map_proof)
    known = check_immutable_rows(p,old,rows,opaque,versions)
    proofs = iter(extensions)
    def advance(_key,_slot,old_head,ref):
        if old_head is None: return terminal.one(ref)
        entry = next(proofs,None)
        require(type(entry) is list and len(entry)==3 and type(entry[0]) is list,"missing posting extension")
        return terminal.append(old_head,ref,terminal.Update(tuple(map(item_read,entry[0])),entry[1],entry[2]))
    used,new = derive(old,m.rows,known,advance)
    exhausted = object()
    require(len(changes)==len(new) and next(proofs,exhausted) is exhausted,"incorrect directory update count")
    pin = old.index
    for row,evidence in zip(new,changes,strict=True):
        pin = p.change_version(pin,row.slot,evidence)
    result = Cut(old.size+m.count,raw,used,old.row_count+len(new),p.extend_rows(old,new,row_peaks),pin,frame.after)
    p.valid(result)
    return result,m,new


def verify(p,old,frame,packet):
    return verify_emissions(p,old,frame,packet)[0]


class Archive:
    def __init__(self,p,source_tree,raw_records):
        self.p,self.source,self.raw_records = p,source_tree,raw_records
        self.histories = [None]
        self.lookup,self.keys = WordTrie(256,619,64),KnownGapMap(256,64)
        self.by_slot = [[]]
        self.bodies,self.postings = [],[]
        self.rows,self.index = Directory(TreeHash,True),slots.Archive(p.directory)
        self._add_row(Row(0,1,None,None,None))
        self.cut = p.genesis()
        self.pins = {self.cut}
        self.failed = False

    def _add_row(self,row):
        ordinal = len(self.bodies)
        body = row.wire()
        self.bodies.append(body)
        self.rows.append_leaf(self.p.row_leaf(body))
        self.by_slot[row.slot].append(ordinal)
        require(len(self.by_slot[row.slot])==row.version,"misnumbered version")
        self.postings.append(self.histories[row.slot].top.history if row.slot else None)
        return self.index.append(row.slot)

    def append(self,frame,m,heads):
        require(not self.failed,"cannot extend an incomplete producer")
        old,p = self.cut,self.p
        inp = [m.count,list(m.roots),[[key_bytes(k),r.encode()] for k,r in m.rows]]
        manifest_rows(p,old,frame,inp)
        require(m.base==old.size and [(k,n.ref) for k,n in heads]==list(m.rows),"different source objects")
        ids = set()
        for key,_ in heads:
            q = self.lookup.locate(key)
            target = q.found if q.found is not None else q.pred
            ids.add(target.value.slot if target is not None else 0)
        ids = sorted(ids)
        ordinals = sorted(self.by_slot[i][-1] for i in ids)
        old_rows = [[i,self.bodies[i]] for i in ordinals]
        known = {r.slot:r for r in (Row.parse(blob,old) for _,blob in old_rows)}
        map_proof = self.index.opening_many(old.index,ids)
        opaque = row_frontier(self.rows,old.row_count,ordinals)
        row_peaks = list(manifest.starting_peaks(self.rows,old.row_count))
        raw_peaks = list(manifest.starting_peaks(self.source,old.size))
        by_key = dict(heads)
        extensions = []
        def advance(key,slot,prior,ref):
            node = by_key[key]
            require(node.ref==ref,"different source segment")
            if prior is None:
                require(slot==len(self.by_slot),"wrong fresh stable slot")
                self.by_slot.append([]); self.histories.append(terminal.Archive())
                q = self.lookup.locate(key)
                require(q.found is None,"already allocated key")
                live = self.keys.advance(key,slot,None,q.pred.value if q.pred else None,q.succ.value if q.succ else None)
                self.lookup.insert(key,live,q)
            archive = self.histories[slot]
            require((archive.top.item if archive.top else None)==prior,"wrong previous posting root")
            proof = archive.add(node)
            if prior is not None:
                extensions.append([[r.encode() for r in proof.prior],proof.old,proof.new])
            return archive.top.item
        try:
            used,new = derive(old,m.rows,known,advance)
            changes = [self._add_row(row) for row in new]
            self.cut = Cut(old.size+m.count,self.source.at(old.size+m.count).root,used,len(self.bodies),
                           self.rows.root(),self.index.pin,frame.after)
            packet = caps.encode([inp,raw_peaks,ids,map_proof,old_rows,opaque,extensions,row_peaks,changes])
            require(verify(p,old,frame,packet)==self.cut,"honest update does not verify")
        except Exception:
            self.failed = True
            raise
        self.pins.add(self.cut)
        return packet

    def row_opening(self,cut,label):
        require(cut in self.pins,"unknown original directory cut")
        key = route(label)
        slot,pred,_ = History(self.keys.roots).find(cut.used-1,key)
        slot = slot if slot is not None else 0 if pred is None else pred
        proof = self.index.opening(cut.index,slot)
        version = slots.read(self.p.directory,cut.index,slot,proof)
        ordinal = self.by_slot[slot][version-1]
        body = self.bodies[ordinal]
        row = Row.parse(body,cut)
        return row,[slot,proof,ordinal,body,list(inclusion_path(self.rows.at(cut.row_count),ordinal))]

    def query(self,cut,label,low,high,latest):
        require(0 <= low <= high <= cut.size,"unknown query window")
        row,identity = self.row_opening(cut,label)
        key = route(label)
        tape,values = [],[]
        if row.key == key:
            tree = self.postings[identity[2]]
            tape = [v if type(v) is bytes else [r.encode() for r in v] for v in posting.prove([tree],low,high,latest)]
            matches = posting.read((tree.ref,),low,high,latest,tuple(v if type(v) is bytes else
                                   tuple(map(ref_read,v)) for v in tape))
            values = [self.raw_records[i] for i,_ in matches]
        return caps.encode([*identity,tape,values])


def check_query_row(p,cut,label,identity):
    p.valid(cut)
    require(type(identity) is list and len(identity)==5,"bad key row opening")
    slot,path,ordinal,body,siblings = identity
    require(uint(slot) and slot < cut.used and uint(ordinal) and ordinal < cut.row_count
            and type(siblings) is list,"invalid key row fields")
    version = p.read_version(cut.index,slot,path)
    p.read_row(cut,ordinal,p.row_leaf(body),siblings)
    row = Row.parse(body,cut)
    require(row.slot == slot and row.version == version,"wide row has another slot or version")
    key = route(label)
    if row.key != key:
        require((row.key is None or row.key < key) and (row.successor is None or key < row.successor),"unproved key gap")
        return row,False
    return row,True


def query(p,cut,label,low,high,latest,packet):
    require(uint(low) and uint(high) and low <= high <= cut.size and type(latest) is bool,"invalid original window")
    v = caps.decode(packet)
    require(type(v) is list and len(v)==7,"bad slot lookup")
    posted,data = v[5:]
    require(type(posted) is list and type(data) is list and all(type(r) is bytes for r in data),"invalid posting query")
    row,found = check_query_row(p,cut,label,v[:5])
    if not found:
        require(not posted and not data,"extra posting data for absent key")
        return ()
    items = []
    for item in posted:
        if type(item) is bytes: items.append(item)
        else:
            require(type(item) is list and len(item)==2,"invalid posting fork")
            items.append(tuple(map(ref_read,item)))
    matches = posting.read((row.head.ref,),low,high,latest,tuple(items))
    require(len(data)==len(matches) and all(TreeHash.leaf(raw)==h for (_,h),raw in zip(matches,data,strict=True)),
            "different original payloads")
    return tuple((pos,raw) for (pos,_),raw in zip(matches,data,strict=True))


def read_original(p,cut,size,raw_root,bridge,label,low,high,latest,packet):
    require(uint(size) and size <= cut.size and uint(high) and high <= size,"lookup exceeds the pinned original prefix")
    verify_consistency(size,cut.size,raw_root,cut.raw,bridge)
    return query(p,cut,label,low,high,latest,packet)
