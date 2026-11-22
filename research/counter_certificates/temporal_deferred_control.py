"""Strong chronological control: keep native state but materialize hashes only at requested releases."""

from dataclasses import replace
import age_hash_forest as forest
from birth_registry import head as birth_head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from nested_binary_control import head
import nested_postings as hist
from nested_terminal import Frontier
from registered_rows import Entry,combined
from shared_window_genesis import write_keys
from single_posting_merkle import Directory


class Deferred:
    def __init__(self,epochs,policy,grouped,*,immediate=False):
        self.epochs=set(epochs);self.policy=policy;self.grouped=grouped;self.immediate=immediate
        self.frame={};self.dirty={};self.active={};self.directory=Directory()
        self.archive=forest.Archive(forest.Suite(policy.scope)) if grouped else None
        self.new=[];self.edits=[];self.base=0
        self.groups=self.p=self.folds=self.max_frame=0
        self.roots={0:self.root} if 0 in self.epochs else {}

    @property
    def root(self):
        return combined(self.policy,self.archive.root,self.directory.root) if self.grouped else self.directory.root

    def add(self,epoch,rows):
        last=None;atom=None
        for k,p,h in rows:
            if p!=last:atom=hist.atom(p,h);last=p
            if k not in self.frame:self.frame[k]=[0,[]]
            g=self.frame[k];hist.carry(g[0],g[1],atom,hist.join);g[0]+=1;self.p+=1

    def end(self,epoch):
        self.max_frame=max(self.max_frame,len(self.frame));self.groups+=len(self.frame)
        for name in sorted(self.frame):
            key=route(name);_,peaks=self.frame[name];ref=hist.fold(peaks,hist.join)
            if self.grouped:
                j=self.base+len(self.new)
                prior=self.active.get(key);leaf=TreeHash.leaf(ref.encode())
                if prior is None:
                    item=Entry(key,1,ref.first,leaf,self.policy.start(key))
                    self.dirty[key]=birth_head(self.policy.scope,key,ref.first)
                else:
                    i,last=prior;marked=replace(last,following=j+1)
                    if i<self.base:self.edits.append((i,last.tag(self.policy),marked.tag(self.policy)))
                    else:self.new[i-self.base]=marked
                    item=Entry(key,last.rank+1,ref.first,leaf,last.chain(self.policy))
                self.new.append(item);self.active[key]=j,item
            else:
                if key not in self.active:self.active[key]=Frontier()
                self.dirty[key]=self.active[key].append_leaf(ref)
        self.frame.clear()
        if epoch in self.epochs or self.immediate:
            if self.grouped:
                self.archive.batch(self.edits,[v.tag(self.policy) for v in self.new])
                self.base+=len(self.new);self.new.clear();self.edits.clear()
                updates=self.dirty
            else:updates={k:head(v) for k,v in self.dirty.items()}
            write_keys(self.directory,updates);self.dirty.clear();self.folds+=1
            if epoch in self.epochs:self.roots[epoch]=self.root

    def result(self,epochs):
        return [self.roots[e] for e in epochs],dict(groups=self.groups,occurrences=self.p,native_materializations=self.folds,
            resident_keys=len(self.active),maximum_frame_keys=self.max_frame,spill_file_bytes=0)
