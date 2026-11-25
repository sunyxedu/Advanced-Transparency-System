"""Controlled periodic base-Huffman/overflow-Merkle reconstruction of HMT §3.

The period is measured in original issuances. Counts are exact and may be read
for every key. The paper gives membership relative to an accepted root; this
control prices that role without treating an old-root migration proof as free.
"""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

from ct_semantic_index import varint
from external_prefix_caps import decode,encode
from incidence_merkle import word,digest,post_parts,posting_transition
from packed_digit_runs import require
from traffic_aware_merkle import _huffman,heaviest_tree


def H(tag,a=b'',b=b''):
    return sha256(tag+a+b).digest()


EMPTY=H(b'HctEmpty')


class Nodes:
    def __init__(self):
        self.by_pair={}
        self.words=[EMPTY]
        self.children=[None]
        self.owners=[None]
        self.leaf_ids={}
        self.hit_checks=0

    def leaf(self,k,n,post):
        val=(k,n,post)
        old=self.leaf_ids.get(val)
        if old is not None:
            return old
        new=len(self.words)
        d=H(b'HctEntry',varint(len(k))+k+word(n),post)
        self.leaf_ids[val]=new
        self.words.append(d);self.owners.append(val);self.children.append(None)
        return new

    def join(self,x,y):
        self.hit_checks+=1
        identity=(x,y)
        old=self.by_pair.get(identity)
        if old is not None:
            return old
        z=len(self.words);self.by_pair[identity]=z
        self.words.append(H(b'HctInner',self.words[x],self.words[y]))
        self.children.append(identity);self.owners.append(None)
        return z

    def path(self,tree,key):
        if tree==0:return None,0
        parent={}
        stack=[tree]
        probes=0
        while stack:
            n=stack.pop();probes+=1
            pair=self.children[n]
            if pair is None:
                row=self.owners[n]
                if row[0]==key:
                    chain=[]
                    while n!=tree:
                        n,sibling,side=parent[n]
                        chain.append((side,self.words[sibling]))
                    return (row,chain),probes
            else:
                left,right=pair
                parent[left]=(n,right,0)
                parent[right]=(n,left,1)
                stack.extend((right,left))
        return None,probes


def pack(ids,bank):
    def rec(a,b):
        if b==a+1:return ids[a]
        m=a+(1<<((b-a-1).bit_length()-1))
        return bank.join(rec(a,m),rec(m,b))
    return rec(0,len(ids)) if ids else 0


def materialize(shape,current,bank):
    if shape is None:return 0
    if isinstance(shape,bytes):return current[shape]
    return bank.join(materialize(shape[0],current,bank),materialize(shape[1],current,bank))


def exported(a,b):
    return H(b'HctBOv01',a,b) if b!=EMPTY else H(b'HctBOnly',a)


def verify_membership(pinned,key,n,post,side,tape,peer):
    require(side in (0,1) and len(post)==32 and len(peer)==32,'invalid HuffMHT membership')
    h=H(b'HctEntry',varint(len(key))+key+word(n),post)
    for left,sib in tape:
        require(left in (0,1) and len(sib)==32,'truncated HuffMHT path')
        h=H(b'HctInner',sib,h) if left else H(b'HctInner',h,sib)
    return (exported(h,peer) if side==0 else exported(peer,h))==pinned


@dataclass(slots=True)
class Snapshot:
    root:bytes
    base:int
    overflow:int


def read_positive(pinned,key,packet,*,tiered=False):
    side,size,bits,words,other,n,post=decode(packet)
    require(type(side) is int and type(size) is int and size>=0 and type(bits) is bytes and
            len(bits)==(size+7)//8 and (not size%8 or not bits[-1]>>(size%8)) and
            type(words) is bytes and len(words)==32*size and type(other) is bytes and
            type(n) is int and n>0 and type(post) is bytes and len(post)==32,'wrong member proof frame')
    tape=[((bits[i//8]>>(i%8))&1,words[32*i:32*i+32]) for i in range(size)]
    if not tiered:
        require(len(other)==32 or (other==b'' and side==0),'wrong base or overflow peer')
        require(verify_membership(pinned,key,n,post,side,tape,other or EMPTY),'unlicensed single-tier member')
    else:
        require(side in (0,1,2) and len(other) in (32,64) and (side!=0 or len(other)==32)
                and (side!=2 or len(other)==64),'wrong original tier siblings')
        h=H(b'HctEntry',varint(len(key))+key+word(n),post)
        for bit,v in tape:
            h=H(b'HctInner',v,h) if bit else H(b'HctInner',h,v)
        if side==0:
            value=H(b'HctTiers',h,other)
        else:
            peer=other[32:] or EMPTY
            hot=exported(h,peer) if side==1 else exported(peer,h)
            value=H(b'HctTiers',other[:32],hot)
        require(value==pinned,'unlicensed two-tier member')
    return n,post


def run_huff(frames,period):
    bank=Nodes();weights=Counter()
    rows,current={},{}
    base=None;pending=[];states=[]
    rebuilds=post_work=0
    for t,frame in enumerate(frames,1):
        for key,changes in frame:
            if key not in rows:pending.append(key)
            n,p=rows.get(key,(0,None))
            _,updated,m=posting_transition(n,changes,post_parts(p,n,len(changes)) if n else [])
            n+=len(changes)
            rows[key]=(n,updated);current[key]=bank.leaf(key,n,digest(updated))
            post_work+=m;weights[key]+=1
        if t%period==0:
            base=_huffman([(w,k,k) for k,w in weights.items()])
            pending=[]
            rebuilds+=1
        a=materialize(base,current,bank)
        b=pack([current[k] for k in pending],bank)
        states.append(Snapshot(exported(bank.words[a],bank.words[b]),a,b))
    sample=Counter();calendar=set(i*(len(frames)-1)//9 for i in range(10))
    hp=sha256()
    for e,state in enumerate(states):
        hp.update(state.root)
        if e not in calendar or not frames[e]:continue
        here=list(dict(frames[e]))
        for key in dict.fromkeys((here[0],here[len(here)//2],here[-1])):
            found=None
            for j,tree in enumerate((state.base,state.overflow)):
                found,visited=bank.path(tree,key);sample['router_nodes_scanned']+=visited
                if found is not None:break
            require(found is not None,'missing physical HuffMHT row')
            (_,n,post),path=found
            peer=bank.words[(state.overflow,state.base)[j]]
            require(verify_membership(state.root,key,n,post,j,path,peer),'old HuffMHT membership failed')
            require(not verify_membership(state.root,key,n,bytes(x^1 for x in post),j,path,peer),'wrong assertion accepted')
            directions=sum(side<<i for i,(side,_) in enumerate(path)).to_bytes((len(path)+7)//8,'little')
            wire=encode([j,len(path),directions,b''.join(sib for _,sib in path),
                         peer if j or peer!=EMPTY else b'',n,post])
            require(read_positive(state.root,key,wire)==(n,post),'serialized old HuffMHT response differs')
            sample.update(verified=1,sibling_words=len(path)+int(bool(j) or peer!=EMPTY),membership_wire_bytes=len(wire))
    return dict(rebuild_period=period,rebuilds=rebuilds,root_count=len(set(s.root for s in states)),
                genuine_leaf_versions=len(bank.leaf_ids),distinct_native_forks=len(bank.by_pair),
                honest_full_scan_parent_probes=bank.hit_checks,shared_post_joins=post_work,
                verified_positive_sample=sample,all_roots_sha256=hp.hexdigest())


def heaviest_static(frames):
    traffic=Counter(tuple(k for k,_ in g) for g in frames if g)
    full=heaviest_tree(traffic)
    if full is None:return {}
    root_to_parent={};leaf={}
    todo=[(full,None)]
    while todo:
        node,up=todo.pop()
        own=len(root_to_parent);root_to_parent[own]=up
        if isinstance(node,bytes):
            leaf[node]=own
        else:
            todo.extend(((node[0],own),(node[1],own)))
    touch=0
    for group in frames:
        old=set()
        for k,_ in group:
            ptr=root_to_parent[leaf[k]]
            while ptr is not None and ptr not in old:
                old.add(ptr);ptr=root_to_parent[ptr]
        touch+=len(old)
    return dict(traffic_signatures=len(traffic),keys=len(leaf),initial_forks=len(leaf)-1,batch_fork_sum=touch,
                grant='Algorithm 7 full future cohorts and full registration, no cost for training/routing')


class PackedKeys:
    def __init__(self):
        self.keys=[]
        self.slot={}

    def add(self,key):
        require(key not in self.slot,'duplicate tier resident')
        self.slot[key]=len(self.keys)
        self.keys.append(key)

    def remove(self,key):
        i=self.slot.pop(key)
        last=self.keys.pop()
        if i!=len(self.keys):
            self.keys[i]=last
            self.slot[last]=i


def ratio_hmt(frames,period=500,capacity=16000):
    """§5.2 / Alg. 5 score with exact tally and an unbounded cold candidate cache."""
    bank=Nodes()
    cold,hot,overflow=PackedKeys(),set(),PackedKeys()
    base_shape,base_members=None,set()
    state,leaf_ids={},{}
    weights=Counter(); positions=0
    heads=[];stats=Counter();tails={};hot_exports=set()
    def into_hot(k):
        cold.remove(k); hot.add(k)
        if k not in base_members:overflow.add(k)
    def into_cold(k):
        hot.remove(k); cold.add(k)
        if k not in base_members:overflow.remove(k)
    for e,frame in enumerate(frames,1):
        for k,v in frame:
            if k not in weights:cold.add(k)
            weights[k]+=1
            n,p=state.get(k,(0,None))
            _,p,j=posting_transition(n,v,post_parts(p,n,len(v)) if n else [])
            n+=len(v);state[k]=(n,p);leaf_ids[k]=bank.leaf(k,n,digest(p))
            stats['shared_post_joins']+=j
        eligible=sorted((k for k in cold.keys if 20*weights[k]>e),key=lambda k:(-weights[k],k))
        j=0
        while j<len(eligible) and len(hot)<capacity:
            into_hot(eligible[j]);j+=1;stats['promotions']+=1
        if j<len(eligible) and len(hot)==capacity:
            victim=min(hot,key=lambda k:(weights[k],k))
            if weights[eligible[j]]>weights[victim]:
                into_cold(victim);into_hot(eligible[j]);stats.update(promotions=1,demotions=1)
        if e%period==0:
            base_members=set(hot)
            base_shape=_huffman([(weights[k],k,k) for k in hot])
            overflow=PackedKeys()
            stats['rebuilds']+=1
        # A demoted base slot is retained as a key-bound tombstone until the next periodic rebuild.
        for k in base_members-hot:
            if k not in tails:tails[k]=bank.leaf(k,0,EMPTY)
        base=materialize(base_shape,{k:(leaf_ids[k] if k in hot else tails[k]) for k in base_members},bank)
        over=pack([leaf_ids[k] for k in overflow.keys],bank)
        c=pack([leaf_ids[k] for k in cold.keys],bank)
        hot_root=exported(bank.words[base],bank.words[over])
        hot_exports.add(hot_root)
        pin=H(b'HctTiers',bank.words[c],hot_root)
        heads.append((pin,c,base,over))
        positions+=len(frame)
    candidates=Counter()
    def record_path_pin(k,n,post,tape):
        h=H(b'HctEntry',varint(len(k))+k+word(n),post)
        for bit,side in tape:
            h=H(b'HctInner',side,h) if bit else H(b'HctInner',h,side)
        return h
    for e in sorted({i*(len(frames)-1)//9 for i in range(10)}):
        if not frames[e]:continue
        pin,c,base,over=heads[e]
        ks=[k for k,_ in frames[e]]
        for k in dict.fromkeys((ks[0],ks[len(ks)//2],ks[-1])):
            for j,top in enumerate((c,base,over)):
                match,visits=bank.path(top,k);candidates['unindexed_router_probes']+=visits
                if match is not None and match[0][1]>0:break
            else:raise ValueError('missing HMT positive sample')
            (_,n,post),chain=match
            local=record_path_pin(k,n,post,chain)
            if j==0:
                extra=(exported(bank.words[base],bank.words[over]),)
                actual=H(b'HctTiers',local,extra[0])
            else:
                other=bank.words[over if j==1 else base]
                extra=(bank.words[c],other) if j==2 or other!=EMPTY else (bank.words[c],)
                hh=exported(local,other) if j==1 else exported(other,local)
                actual=H(b'HctTiers',extra[0],hh)
            require(actual==pin,'wrong original two-tier positive membership')
            wrong=record_path_pin(k,n,bytes(b^1 for b in post),chain)
            where=(H(b'HctTiers',wrong,extra[0]) if j==0 else
                   H(b'HctTiers',extra[0],exported(wrong,other) if j==1 else exported(other,wrong)))
            require(where!=pin,'mutated member payload accepted')
            dirs=sum(b<<i for i,(b,_) in enumerate(chain)).to_bytes((len(chain)+7)//8,'little')
            packet=encode([j,len(chain),dirs,b''.join(v for _,v in chain),b''.join(extra),n,post])
            require(read_positive(pin,k,packet,tiered=True)==(n,post),'serialized global HMT response differs')
            candidates.update(verified=1,membership_bytes=len(packet),native_sibling_words=len(chain)+len(extra))
    return dict(incidences=positions,period=period,capacity=capacity,score='g/e > 0.05',
                policy='exact counters and all cold candidates, packed cold/overflow; SHA study ABI, assumed disjoint root',
                tiers=[len(cold.keys),len(hot)],native_leaf_versions=len(bank.leaf_ids),native_forks=len(bank.by_pair),
                distinct_hot_exports=len(hot_exports),distinct_global_roots=len({s[0] for s in heads}),
                full_scan_parent_probes=bank.hit_checks,positive_samples=candidates,calendar=stats,
                all_roots_sha256=sha256(b''.join(s[0] for s in heads)).hexdigest())
