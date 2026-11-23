"""One certified static tree of all (key, valid-from, valid-until, head) facts for the same historical API."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from struct import pack

from ct_cold_disclosure import TreeHash
from lifetime_transpose import Ref,History,birth_leaf,word
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion


def value(key,a,b,head):
    require(word(key) and word(head) and type(a)is int and type(b)is int and 0<=a<b<1<<64,'invalid source validity statement')
    return TreeHash.leaf(b'LTinter1'+key+pack('>QQ',a,b)+head)


def key_leaf(k,birth,count,digest):
    require(word(k) and word(digest) and type(birth)is int and type(count)is int and 0<=birth<1<<64 and 0<count<1<<64,
            'invalid static key posting history')
    return TreeHash.leaf(b'LTkey001'+k+pack('>QQ',birth,count)+digest)


class Flat:
    def __init__(self,epochs,lifetimes,grouped=False):
        self.epochs=epochs;self.lives=tuple(sorted(lifetimes,key=lambda z:(z[2],z[0])));self.by=defaultdict(list)
        self.grouped=grouped;self.directory=Directory(TreeHash,True);self.births=self.directory if grouped else Directory(TreeHash,True)
        self.local={}
        for j,(a,b,k,x) in enumerate(self.lives):
            require(b<=epochs,'future validity endpoint');self.by[k].append((a,b,j))
            if grouped:
                if k not in self.local:self.local[k]=Directory(TreeHash,True)
                self.local[k].append_leaf(value(k,a,b,x))
            else:self.directory.append_leaf(value(k,a,b,x))
        self.keys=sorted(self.by)
        for k,row in self.by.items():
            require(row[-1][1]==epochs and all(a[1]==b[0] for a,b in zip(row,row[1:])),'invalid original key lifetime')
            if grouped:self.directory.append_leaf(key_leaf(k,row[0][0],len(row),self.local[k].root()))
            else:self.births.append_leaf(birth_leaf(k,row[0][0]))
        self.global_root=Ref(self.directory.count,self.directory.root())
        self.roots=(self.global_root,)*epochs

    def group_open(self,j):
        k=self.keys[j];d=self.local[k];row=self.by[k]
        return j,k,row[0][0],len(row),d.root(),inclusion_path(self.directory.at(len(self.keys)),j)

    def birth_open(self,k):
        if not self.grouped:return History.birth_open(self,k)
        j=bisect_left(self.keys,k);n=len(self.keys)
        if j<n and k==self.keys[j]:return (self.group_open(j),)
        return tuple(self.group_open(i) for i in (j-1,j) if 0<=i<n)

    def open(self,t,key):
        require(type(t)is int and 0<=t<self.epochs,'invalid old release')
        row=self.by.get(key,());i=bisect_right(row,t,key=lambda x:x[0])-1
        if i<0:return None
        a,b,j=row[i];r=self.lives[j]
        if not self.grouped:return key,r[3],(a,b,j,inclusion_path(self.directory.at(len(self.lives)),j))
        return key,r[3],(self.group_open(bisect_left(self.keys,key)),
                         (a,b,i,inclusion_path(self.local[key].at(len(row)),i)))


def verify(root,t,key,head,proof):
    a,b,j,path=proof
    require(a<=t<b,'claimed native head did not apply on this original date')
    verify_inclusion(root.count,j,value(key,a,b,head),root.digest,tuple(path))
    return head


def group_birth(root,k,proof):
    if not root.count:
        require(root.digest==TreeHash.empty and not proof,'false empty history dictionary');return None
    for j,q,t,n,h,path in proof:
        verify_inclusion(root.count,j,key_leaf(q,t,n,h),root.digest,tuple(path))
    if len(proof)==1:
        j,q,t,*_=proof[0]
        if q==k:return t
        require((j==0 and k<q) or (j==root.count-1 and q<k),'false static key gap')
    else:
        require(len(proof)==2 and proof[0][0]+1==proof[1][0] and proof[0][1]<k<proof[1][1],'wrong adjacent keys')
    return None


def verify_group(root,t,key,head,proof):
    outer,inner=proof
    require(group_birth(root,key,[outer]) is not None and outer[1]==key,'different static history key')
    return verify(Ref(outer[3],outer[4]),t,key,head,inner)
