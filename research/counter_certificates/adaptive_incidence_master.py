"""One ordered authenticated master for live native rows and permanent migration markers."""

from collections import Counter
from hashlib import sha256

from ct_semantic_index import key_bytes
from external_prefix_caps import decode,encode
from grouped_incidence_avl import Tree,height
from grouped_incidence_neighbors import Bare,Batch
from grouped_incidence_neighbor_query import pair
from incidence_directory import Row,hashes,key_id
from incidence_merkle import EMPTY,is_hash,word
from packed_digit_runs import require


MARKER=b"M"


def _seal(count,h,d):
    return sha256(b"IncMast1"+word(count)+bytes([h])+d).digest()


EMPTY_MASTER=_seal(0,0,EMPTY)


def _fields(name,v):
    require(isinstance(v,(list,tuple)) and len(v)==4,"expected native Row.fields()")
    r=Row.open(v)
    require(r.key==key_id(name),"row belongs to a different original name")
    return tuple(r.fields())


def _valuehash(name,value,work):
    if value==MARKER:
        work["marker_hashes"]+=1
        return sha256(b"IncMark1"+key_id(name)).digest()
    work["row_hashes"]+=1
    return Row.open(value).node().digest


class Leaf(Tree):
    def __init__(self,name,value,stage):
        super().__init__(1,name,1,value,stage=stage)

    def hashed(self,work):
        if self.cached is None:self.cached=_valuehash(self.name,self.post,work)
        return self.cached


class Commands(Batch):
    def __init__(self,commands,stage):
        self.keys=[];self.expected=[];self.next=[]
        for name,before,after in commands:
            require(key_bytes(name) and (not self.keys or self.keys[-1]<name)
                    and (before is not None or after is not None),"invalid sorted master command")
            self.keys.append(name)
            self.expected.append(_fields(name,before) if before is not None else None)
            self.next.append(_fields(name,after) if after is not None else MARKER)
        self.which={k:i for i,k in enumerate(self.keys)}
        self.stage=stage;self.opened=set();self.work=Counter()
        self.received=None;self.replacements={};self.done=set()

    def apply_post(self,i,n,old=None):
        # Structural hook inherited from the AVL batch reader. POST validation is performed
        # by the enclosing source transition; only the exact already-authorized row is opened here.
        require(i not in self.done and old!=MARKER and (old if n else None)==self.expected[i],
                "wrong live row, repeated birth or permanently migrated key")
        self.done.add(i);self.work["births" if not n else "promotions" if self.next[i]==MARKER else "stays"]+=1
        return Leaf(self.keys[i],self.next[i],self.stage)


def _cut(v,known,cmd,names):
    if v not in known:return [v.h,v.cached]
    if v.h>1:return [2,_cut(v.left,known,cmd,names),_cut(v.right,known,cmd,names)]
    i=names[v.name]
    if v.name in cmd.which:return [0,i]
    return [1,i] if v.post==MARKER else [3,i,*v.post[1:]]


def _open(data,names,cmd,items):
    require(isinstance(data,list) and len(data)>=2,"bad master contour")
    if len(data)==2 and type(data[1]) is bytes:
        h,d=data
        require(type(h) is int and 0<h<128 and is_hash(d) and d!=EMPTY,"invalid opaque master sibling")
        v=Tree(h,cached=d);items.append(v);return v
    if data[0]==2:
        require(len(data)==3,"bad master fork")
        left=_open(data[1],names,cmd,items);right=_open(data[2],names,cmd,items)
        require(abs(left.h-right.h)<=1,"misstated master heights")
        return Bare(1+max(left.h,right.h),b"",left=left,right=right)
    require(type(data[1]) is int and 0<=data[1]<len(names),"invalid opened master name")
    name=names[data[1]]
    if data[0]==0:
        require(len(data)==2 and name in cmd.which,"missing claimed old live row")
        value=cmd.expected[cmd.which[name]]
        require(value is not None,"an existing key cannot be born again")
    else:
        require(name not in cmd.which,"unrelated disclosure for a changed key")
        if data[0]==1:
            require(len(data)==2,"bad marker")
            value=MARKER
        else:
            require(data[0]==3 and len(data)==5,"malformed old live row")
            value=_fields(name,[key_id(name),*data[2:]])
    v=Leaf(name,value,0);items.append(v);return v


def apply(master_count,master_root_digest,commands,old_tree=None,wire=None):
    """Apply sorted (name, old_fields_or_None, new_fields_or_None) birth/stay/promote commands."""
    require(type(master_count) is int and 0<=master_count<1<<64 and is_hash(master_root_digest)
            and ((master_root_digest==EMPTY_MASTER)==(master_count==0)),"invalid old master")
    commands=list(commands)
    make=wire is None
    require(make or old_tree is None,"cannot verify with an extra writer tree")
    if not commands:
        require(make or wire==b"","unused empty master update")
        if make and old_tree is not None:
            require(_seal(master_count,old_tree.h,old_tree.hashed(Counter()))==master_root_digest,"unrelated writer tree")
        return master_root_digest,old_tree if make else None,b"",{"count":master_count}
    stage=old_tree.stage+1 if make and old_tree is not None else 1
    cmd=Commands(commands,stage)
    if not make:
        tag,names,proof=decode(wire)
        require(tag==b"IncMCom1" and type(names) is list and all(key_bytes(k) for k in names)
                and names==sorted(set(names)) and set(names).isdisjoint(cmd.keys),"unrelated master certificate")
        items=[]
        old_tree=_open(proof,cmd.keys+names,cmd,items) if proof is not None else None
    require((old_tree is None)==(master_count==0),"incorrect master population")
    oldwork=Counter()
    old_digest=old_tree.hashed(oldwork) if old_tree else EMPTY
    require(_seal(master_count,height(old_tree),old_digest)==master_root_digest,"wrong prior master root")
    if not make and old_tree:cmd.assign(old_tree,items)
    tree=cmd.update(old_tree,0,len(cmd.keys))
    require(len(cmd.done)==len(cmd.keys),"unconsumed master instruction")
    count=master_count+cmd.work["births"]
    root=_seal(count,tree.h,tree.hashed(cmd.work))
    if make:
        prior=len(cmd.opened);cmd.neighbors(old_tree)
        cmd.work["neighbor_extras"]=len(cmd.opened)-prior
        names=sorted({v.name for v in cmd.opened if v.h==1}-set(cmd.keys))
        ids={k:i for i,k in enumerate([*cmd.keys,*names])}
        wire=encode([b"IncMCom1",names,_cut(old_tree,cmd.opened,cmd,ids) if old_tree else None])
    else:
        for field,v in oldwork.items():cmd.work["old_"+field]=v
        cmd.work["neighbor_extras"]=sum(oldwork.values())-len(cmd.opened)
    cmd.work["count"]=count
    cmd.work["authenticated_old_nodes"]=len(cmd.opened) if make else sum(oldwork.values())
    return root,tree if make else None,wire,dict(cmd.work)


def _public(state):
    return state if state is None or state==MARKER else list(state)


def lookup(tree,name):
    require(key_bytes(name),"invalid original name")
    v=tree
    while v is not None and v.h>1:v=v.left if name<v.name else v.right
    return _public(v.post) if v is not None and name==v.name else None


def _shown(v,opened):
    if v not in opened:return [v.h,v.cached]
    if v.h>1:return [2,_shown(v.left,opened),_shown(v.right,opened)]
    return [0,v.name,MARKER if v.post==MARKER else list(v.post[1:])]


def prove_point(tree,name):
    require(key_bytes(name),"invalid requested name")
    if tree is None:return b""
    v=tree;peer_root=None;bits=0;heights=bytearray();sides=bytearray();opened=set()
    while v.h>1:
        opened.add(v)
        if name<v.name: child,peer=v.left,v.right;peer_root=peer
        else: child,peer=v.right,v.left;bits|=1<<len(heights)
        heights.append(peer.h);sides.extend(peer.cached);v=child
    opened.add(v)
    if v.name==name:
        return encode([b"IncMPnt1",MARKER if v.post==MARKER else list(v.post[1:]),
                       bits.to_bytes((len(heights)+7)//8,"little"),bytes(heights),bytes(sides)])
    if name>v.name and peer_root is not None:
        while peer_root.h>1:
            opened.add(peer_root);peer_root=peer_root.left
        opened.add(peer_root)
    return encode([b"IncMGap1",_shown(tree,opened)])


def _point_value(name,material):
    if material==MARKER:return MARKER
    require(type(material) is list and len(material)==3,"invalid disclosed master row")
    return _fields(name,[key_id(name),*material])


def _read_gap(v,marks):
    require(type(v) is list,"malformed old master point")
    if len(v)==2:
        h,d=v
        require(type(h) is int and 0<h<128 and is_hash(d) and d!=EMPTY,"invalid gap hash")
        marks.append(None);return h,d
    if v[0]==0:
        _,name,material=v
        require(key_bytes(name),"invalid gap name")
        marks.append(name);return 1,_valuehash(name,_point_value(name,material),Counter())
    require(v[0]==2 and len(v)==3,"invalid gap structure")
    return pair(_read_gap(v[1],marks),_read_gap(v[2],marks))


def read_point(master_count,master_root_digest,name,wire):
    require(type(master_count) is int and 0<=master_count<1<<64 and is_hash(master_root_digest)
            and key_bytes(name),"invalid master point")
    if not master_count:
        require(master_root_digest==EMPTY_MASTER and wire==b"","wrong empty point")
        return None
    data=decode(wire)
    if data[0]==b"IncMGap1":
        require(len(data)==2,"malformed absence")
        marks=[]
        h,d=_read_gap(data[1],marks)
        require((marks[0] is not None and name<marks[0]) or (marks[-1] is not None and marks[-1]<name)
                or any(a is not None and b is not None and a<name<b for a,b in zip(marks,marks[1:])),
                "not an old adjacent name gap")
        state=None
    else:
        tag,values,bits,heights,tape=data
        require(tag==b"IncMPnt1" and type(bits) is bytes and type(heights) is bytes and
                len(bits)==(len(heights)+7)//8 and int.from_bytes(bits,"little")>>len(heights)==0,
                "invalid occupied master path")
        state=_point_value(name,values)
        h,d=1,_valuehash(name,state,Counter())
        peers=hashes(tape)
        require(len(peers)==len(heights) and all(0<x<128 for x in heights),"incomplete old point")
        for i in reversed(range(len(heights))):
            peer=(heights[i],peers[i])
            h,d=pair(peer,(h,d)) if bits[i//8]>>(i%8)&1 else pair((h,d),peer)
    require(_seal(master_count,h,d)==master_root_digest,"different held master")
    return _public(state)
