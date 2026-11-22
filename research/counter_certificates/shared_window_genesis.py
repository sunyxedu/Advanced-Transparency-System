"""Cold reads from external raw genesis, an approved deterministic mapper, a public calendar and application-held roots."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import zstandard

import age_hash_forest as forest
from birth_registry import head as birth_head
from check_ct_certified_service import policy
import checkpoint_manifest as manifest
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
import joint_binary_map as patricia
from monotone_graph import Reader
import nested_binary_control as binary
import nested_terminal as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as grouped
import shared_window_genesis_head as signed
import single_posting_merkle as merkle
from vindex_history import digest, uint


TAG=b'GR1'


def public_request(calendar, requests):
    require(all(uint(n) and n>0 for n in calendar) and all(a<b for a,b in zip(calendar,calendar[1:])),
            'incorrect public original issuance calendar')
    pins,issued={},{}
    ends=(0,*calendar)
    for item in requests:
        require(type(item) in (list,tuple) and len(item)==8,'incorrect application request')
        i,n,raw,key,lo,hi,last,root=item
        require(uint(i) and i<len(ends) and uint(n) and uint(lo) and uint(hi) and lo<=hi<=n<=ends[i]
                and digest(raw) and digest(root) and type(key) is bytes and type(last) is bool,
                'unbound original cutoff or key window')
        require(pins.setdefault(n,raw)==raw and issued.setdefault(i,root)==root,'conflicting original application pins')
    return pins,issued,ends[max(issued,default=0)]


def record_tape(values, layout):
    if layout==0:
        return caps.encode(values)
    lengths=[varint(len(v)) for v in values]
    if layout==1:
        return b''.join(x for pair in zip(lengths,values,strict=True) for x in pair)
    return b''.join(lengths)+b''.join(values)


def records(tape, layout, count):
    require(type(tape) is bytes,'missing original raw records')
    if layout==0:
        rows=caps.decode(tape)
        require(type(rows) is list and len(rows)==count and all(type(v) is bytes for v in rows),
                'invalid original record count or encoding')
        return rows
    require(layout in (1,2) and count<=len(tape),'invalid prefix framing')
    r=Reader(tape)
    if layout==1:
        result=[r.take(natural(r)) for _ in range(count)]
    else:
        sizes=[natural(r) for _ in range(count)]
        result=[r.take(n) for n in sizes]
    r.done()
    return result


def pack(evidence, raw, wasm=None, levels=(3,19)):
    best=None
    metrics={}
    for layout in range(3):
        tape=record_tape(raw,layout)
        area=caps.encode([evidence,tape,wasm])
        if layout==0:
            metrics['literal_original_bytes']=sum(map(len,raw))
        for z in (0,*levels):
            compressor=zstandard.ZstdCompressor(level=z) if z else None
            candidate=TAG+bytes([layout+4*bool(z)])+(compressor.compress(area) if z else area)
            if best is None or len(candidate)<len(best):
                best=candidate
                metrics.update(layout=layout,level=z,selected_framed_original_bytes=len(tape),
                               selected_zstd_original_bytes=len(compressor.compress(tape)) if z else len(tape))
            metrics[f'layout{layout}_z{z}']=len(candidate)
    return best,metrics


def unpack(wire, count, max_expanded=1<<30):
    require(type(wire) is bytes and len(wire)>=4 and wire[:3]==TAG and wire[3] in (0,1,2,4,5,6),
            'invalid genesis session')
    flags=wire[3]
    body=wire[4:]
    if flags&4:
        require(0<=zstandard.frame_content_size(body)<=max_expanded,'oversized original source frame')
        body=zstandard.ZstdDecompressor().decompress(body,max_output_size=max_expanded,allow_extra_data=False)
    require(len(body)<=max_expanded,'oversized raw genesis packet')
    payload=caps.decode(body)
    require(type(payload) is list and len(payload)==3 and (payload[2] is None or type(payload[2]) is bytes),
            'invalid original signed-replay body')
    return payload[0],records(payload[1],flags&3,count),payload[2]


def write_keys(tree, changes):
    keys=sorted(changes)
    if keys:
        leaves=[merkle.leaf(k,changes[k]) for k in keys]
        tree.node=patricia.merge(tree.node,keys,leaves,0,len(keys))


class BinaryIndex:
    def __init__(self):
        self.ends={}
        self.tree=merkle.Directory()

    def append(self,pairs):
        changes={}
        for key,node in pairs:
            if key not in self.ends:
                self.ends[key]=terminal.Archive()
            end=self.ends[key]
            # Full data lets the canonical carry run without its detached change proof.
            record=terminal.Part(end.manager.count,terminal.one(node.ref),node)
            end.manager.append_leaf(end.put(record))
            changes[key]=binary.head(end.top.item)
        write_keys(self.tree,changes)

    @property
    def root(self):
        return self.tree.root


class GroupIndex:
    def __init__(self,p):
        self.p=p
        self.births=merkle.Directory()
        self.rows=forest.Archive(forest.Suite(p.scope))
        self.values=[]
        self.live={}

    def append(self,pairs):
        updated,additions,new_keys=[],[],{}
        for key,node in pairs:
            pos=node.ref.first
            leaf=TreeHash.leaf(node.ref.encode())
            j=self.live.get(key)
            ordinal=len(self.values)
            if j is None:
                item=grouped.Entry(key,1,pos,leaf,self.p.start(key))
                new_keys[key]=birth_head(self.p.scope,key,pos)
            else:
                old=self.values[j]
                marked=replace(old,following=ordinal+1)
                updated.append((j,old.tag(self.p),marked.tag(self.p)))
                self.values[j]=marked
                item=grouped.Entry(key,old.rank+1,pos,leaf,old.chain(self.p))
            self.live[key]=ordinal
            self.values.append(item)
            additions.append(item.tag(self.p))
        self.rows.batch(updated,additions)
        write_keys(self.births,new_keys)

    @property
    def root(self):
        return grouped.combined(self.p,self.rows.root,self.births.root)


def read(trust, kind, calendar, requests, wire, reader, wasm, go=None):
    pins,issued,count=public_request(calendar,requests)
    require(kind in ('ordinary','grouped'),'unknown native auxiliary representation')
    evidence,rows,transmitted=unpack(wire,count)
    tree=Directory(TreeHash,True)
    leaves=[TreeHash.leaf(r) for r in rows]
    for leaf in leaves:
        tree.append_leaf(leaf)
    terminal_cut=tree.at(count)
    size,siblings,forks=signed.read(trust.origin,terminal_cut,evidence,go)
    for n,h in pins.items():
        require((terminal_cut.root if n==count else tree.at(n).root)==h,'different original application raw pin')
    native=BinaryIndex() if kind=='ordinary' else GroupIndex(trust.rules())
    require(0 not in issued or issued[0]==native.root,'different initial auxiliary root')
    positions=defaultdict(list)
    keys={r[3] for r in requests}
    groups=incidences=0
    with TemporaryDirectory() as scratch:
        if transmitted is not None:
            wasm=Path(scratch)/'approved.wasm'
            wasm.write_bytes(transmitted)
        require(wasm is not None and sha256(Path(wasm).read_bytes()).digest()==trust.policy,'unapproved direct mapper')
        with policy(reader,wasm,trust.policy) as project:
            base=0
            for i,end in enumerate(calendar[:max(issued,default=0)],1):
                names=project(rows[base:end])
                _,pairs=manifest.from_leaves(trust.policy,base,leaves[base:end],names)
                native.append(pairs)
                if i in issued:
                    require(native.root==issued[i],'different reconstructed original auxiliary root')
                groups+=len(pairs)
                for p,labels in enumerate(names,base):
                    active=set(labels)
                    incidences+=len(active)
                    for k in active&keys:
                        positions[k].append(p)
                base=end
    answers=[]
    for _,_,_,key,lo,hi,last,_ in requests:
        found=positions[key]
        a,b=bisect_left(found,lo),bisect_left(found,hi)
        selected=found[b-1:b] if last and a<b else found[a:b]
        answers.append(tuple((p,rows[p]) for p in selected))
    distinct=set(pins)|{count}
    return answers,dict(external_signed_size=size,source_records=count,source_bytes=sum(map(len,rows)),
                        native_frames=max(issued,default=0),old_auxiliary_pins=len(issued),raw_pins=len(pins),
                        group_updates=groups,key_occurrences=incidences,signature_siblings=siblings,
                        signed_frontier_forks=forks,raw_leaf_hashes=count,public_rfc_forks=count-count.bit_count()+
                        sum(n.bit_count()-1 for n in distinct if n),queries=len(requests),receipt_bytes=0)
