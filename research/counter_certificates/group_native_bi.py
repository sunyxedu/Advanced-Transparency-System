"""Open a genuine BI key as its single posting root or its actual inputs to the original typed MMB."""

from bisect import bisect_right
from functools import lru_cache
from itertools import product

from compact_manifest_projection import natural
from ct_balance_log import route
from ct_semantic_index import varint
import joint_binary_map as pat
from linear_belt import Topology
from monotone_graph import Reader
import nested_terminal as terminal
from packed_digit_runs import require
import rank_envelope_batch as rank
import rank_inferred_batch as inferred
from rank_integer_flow import SparseClosure
from scaled_go_rank_control import directory, group_queries, restore
import shared_window_codec as codec
from vindex_history import uint


@lru_cache(maxsize=512)
def terminal_height(inputs):
    require(type(inputs) is int and 0<inputs<1<<64,'invalid original terminal input count')
    def direct(node):
        return node.height if node.height is not None else 1+max(direct(c) for c in node.children)
    return direct(Topology(inputs).root)


def requested_leaves(node,total,parent=-1):
    if node is None:
        require(parent<0,'empty child inside native directory')
        return set()
    if type(node) is bytes:
        require(len(node)==32,'invalid native hidden branch')
        return set()
    if type(node) is int:
        require(0<=node<total,'unknown original queried leaf')
        return {node}
    require(type(node) is list and len(node) in (2,3),'invalid joint native directory')
    if len(node)==2:
        require(type(node[0]) is bytes and len(node[0])==32 and type(node[1]) is bytes and len(node[1])==48,
                'invalid original native neighbor')
        return set()
    bit=node[0]
    require(type(bit) is int and parent<bit<256,'invalid original directory split')
    a=requested_leaves(node[1],total,bit)
    b=requested_leaves(node[2],total,bit)
    require(not a&b,'repeated original queried key')
    return a|b


def header_code(reader):
    first=reader.number(1)
    if first<128:
        return first
    rest=natural(reader)
    value=(rest<<7)|(first&127)
    require(rest and value<1<<65,'invalid native 64-bit group count selector')
    return value


class Producer:
    def __init__(self,archive,views,tree,rows,queries,cover):
        self.cover=cover
        self.views=views
        self.tree,self.rows=tree,rows
        self.jobs,self.pins,_=group_queries(views,cover,queries)
        self.keys=sorted(self.jobs)
        routes=[route(k) for k in self.keys]
        require(len(set(routes))==len(routes),'routed key collision')
        ordered=sorted(routes)
        cut=pat.old_cut(archive.native[cover],ordered,0,len(ordered))
        self.cut=directory(cut,{k:i for i,k in enumerate(routes)})
        self.forest={}; self.groups={}; self.claimed={}; self.items={}
        for k,r in zip(self.keys,routes,strict=True):
            times,versions=archive.versions.get(r,((),()))
            g=bisect_right(times,views[cover].size)
            current=versions[g-1] if g else None
            old=[v.history for v in archive.base.index.ends[r].nodes if v is not None
                 and v.left is None and v.start<g] if g else []
            require(len(old)==g and (not current or (current.item.inputs==g and current.item.height==terminal_height(g))),
                    'different historical group cardinality or MMB geometry')
            if g:
                clean=terminal.Frontier()
                for subtree in old: clean.append_leaf(subtree.ref)
                require(clean.root==current.item,'original input groups do not reconstruct historical typed MMB')
            self.forest[k]=[current.history] if g else []
            self.groups[k]=old
            self.items[k]=current.item if g else None
            self.claimed[k]=rank.batch_positions(self.forest[k],self.jobs[k])
        self.eligible=tuple(k for k in self.keys if len(self.groups[k])>1)

    def emit(self,split,*,closure=SparseClosure):
        require(set(split)<=set(self.eligible),'unknown native group selection')
        head=bytearray()
        forest={}
        for k in self.keys:
            old=self.groups[k];g=len(old)
            forest[k]=old if k in split else self.forest[k]
            if not g: continue
            if g==1:
                head.append(0)
            elif k in split:
                head.extend(varint(2*(g-1)))
            else:
                head.extend(varint(2*(g-1)+1));head.extend(self.items[k].root)
        v=self.views[self.cover]
        proof,stats=inferred.encode(self.tree.at(v.size),forest,self.jobs,self.claimed,self.pins,self.rows,
                                    strategy='best',derive_roots=True,bulk=True,closure=closure)
        return [b'BIgroups1',self.cover,self.cut,bytes(head),proof],stats

    def select(self):
        """Exact outer-mask enumeration for up to eight multi-group keys. Afterwards use checked single-key moves."""
        keys=self.eligible;all_keys=frozenset(keys);memo={}
        def price(selected):
            mask=frozenset(selected)
            if mask not in memo:
                packet,stats=self.emit(mask)
                wire,prices=codec.encode(packet)
                memo[mask]=(len(wire),wire,stats,prices)
            return memo[mask][0]
        price(frozenset());price(all_keys)
        if len(keys)<=8:
            for flags in product((False,True),repeat=len(keys)):
                price(k for k,v in zip(keys,flags,strict=True) if v)
            exact=True
        else:
            exact=False
            current=min(memo,key=lambda m:(price(m),len(m)))
            # Limit planning work for high fanout. Report this search separately from the exhaustive menu.
            for _ in range(2):
                changed=False
                for k in keys:
                    trial=current.symmetric_difference((k,))
                    if price(trial)<price(current):
                        current=trial;changed=True
                if not changed: break
        best=min(memo,key=lambda m:(price(m),len(m),tuple(sorted(m))))
        choices={'folded':frozenset(),'grouped':all_keys,'mixed':best}
        return {name:memo[mask][1] for name,mask in choices.items()},dict(
            candidate_keys=len(keys),exhaustive_masks=exact,scored_masks=len(memo),chosen_split=len(best),
            chosen_split_routes=[route(k).to_bytes(32,'big').hex() for k in sorted(best)],
            modes={name:dict(bytes=memo[mask][0],rank=memo[mask][2],transport=memo[mask][3],
                        folded_multi=len(keys)-len(mask),split_keys=len(mask),source_groups=sum(len(self.groups[k]) for k in mask))
                   for name,mask in choices.items()})


def read(views,queries,packet,*,calendar=None):
    require(type(packet) is list and len(packet)==5 and packet[0]==b'BIgroups1' and uint(packet[1])
            and packet[1] in views and type(packet[3]) is bytes and type(packet[4]) is bytes,'wrong native group packet')
    _,cover,cut,meta,proof=packet
    jobs,pins,normalized=group_queries(views,cover,queries)
    keys=sorted(jobs);routes=[route(k) for k in keys]
    seen=requested_leaves(cut,len(keys))
    reader=Reader(meta);specs={};needed=0
    for i,k in enumerate(keys):
        if i not in seen:
            specs[k]=0,None
            continue
        mode=header_code(reader)
        if not mode:
            specs[k]=1,None
        else:
            g=1+mode//2
            require(mode>=2 and 1<g<=cover,'invalid native group count or selector')
            specs[k]=g,reader.take(32) if mode&1 else None
        g,ending=specs[k]
        needed+=1 if ending is not None else g
    require(needed<=len(proof),'native group counts exceed rank proof')
    reader.done()
    placeholders={k:[None]*(1 if ending is not None else g) for k,(g,ending) in specs.items()}
    count={'verified_group_inputs':0,'typed_mmb_joins':0,'folded_multi_roots':0}
    def bind(roots):
        items=[]
        for k in keys:
            g,ending=specs[k];parts=roots[k]
            if not g:
                require(not parts,'spurious absent group');items.append(None)
            elif ending is not None:
                require(len(parts)==1,'invalid folded native posting root')
                items.append(terminal.Item(g,terminal_height(g),parts[0],ending))
                count['folded_multi_roots']+=1
            else:
                require(len(parts)==g,'wrong original group sequence')
                native=terminal.Frontier();prior=-1
                for ref in parts:
                    if calendar is not None:
                        j=bisect_right(calendar,ref.first)
                        require(prior<j<cover and ref.last<calendar[j],'group crosses an authenticated source release')
                        prior=j
                    native.append_leaf(ref)
                require(native.root.inputs==g,'different reconstructed native terminal')
                count['verified_group_inputs']+=g
                count['typed_mmb_joins']+=native.joins
                items.append(native.root)
        restore(cut,routes,items,views[cover].mapping)
    answers,work=inferred.read(views[cover].size,placeholders,jobs,pins,proof,bind_roots=bind)
    return [answers[q] for q in normalized],dict(**work,**count)
