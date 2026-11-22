"""Recertify a single chronological validity root under a horizon-independent point-code envelope."""

from dataclasses import replace
from struct import pack

from age_biased_catalogue import geometry
from monotone_graph import field,Reader
from omega_age_catalogue import omega_geometry
from packed_digit_runs import require
from validity_history import Nodes
from validity_step import overlay
import validity_source as source
import validity_update_source as step


class OmegaTable:
    def __init__(self,dated):
        self.find=dated.find
        self.posts=dated.posts
        self.chains=dated.chains
        self.objects=dated.objects
        self.layout=omega_geometry(len(self.objects))
        self.tree=Nodes([v.digest() for v in self.objects],self.layout)
        self.root=self.tree.root


def original(source_type,identities,cert):
    image,base,update,bh=identities
    return cert if source_type=='static' else step.unwrap(cert,update,base,bh)


def unpack(identities,journal):
    r=Reader(journal)
    require(r.take(8)==b'AVomega1' and r.take(128)==b''.join(identities),'unapproved history recoding')
    inner=r.take(r.number(4));omega=r.take(32);r.done()
    return inner,omega


def bind(kind,trust,identities,issuer,notes,requests,parts,journal):
    inner,root=unpack(identities,journal)
    state=source.bind(kind,trust,identities[-1],issuer,notes,requests,parts,inner)
    require(state.uniform is False,'wrong source certificate order')
    return replace(state,uniform=omega_geometry(state.count),root=root)


def splice(identities,source_type,endorsement,parent,old,edits,fresh,end_count,frontiers):
    new=original(source_type,identities,endorsement)
    require(0<=old<=end_count and len(fresh)==end_count-old and all(0<=i<old for i in edits),'incorrect edit counts')
    body=(b'AVomin01'+b''.join(identities)+bytes([int(source_type=='step')])+field(endorsement)+field(parent or None)+
          pack('>I',len(edits))+b''.join(pack('>Q',i)+edits[i][0]+edits[i][1] for i in sorted(edits))+b''.join(fresh)+
          b''.join(field(siblings or None) for siblings in frontiers))
    return body,b'AVomega1'+b''.join(identities)+field(new)


def edit_frontiers(old,edits,fresh,schemes):
    before={i:a for i,(a,b) in edits.items()}
    after={i:b for i,(a,b) in edits.items()}
    result=[]
    for scheme,root,old_subtree in schemes:
        hashes=[]
        def get(i,j):
            h=old_subtree(i,j);hashes.append(h);return h
        current=overlay(old,root,before,after,fresh,get,scheme=scheme,leaf=lambda x:x)
        result.append((b''.join(hashes),current))
    return result


def make(identities,source_type,endorsement,parent,prior,current):
    checked=OmegaTable(current)
    if prior is None:
        n=0;edits={};fresh=[v.digest() for v in current.objects];frontiers=[b'',b'']
    else:
        omega=OmegaTable(prior)
        n=len(prior.objects)
        assert unpack(identities,parent)[1]==omega.root
        edits={i:(v.digest(),current.objects[i].digest()) for i,v in enumerate(prior.objects) if v!=current.objects[i]}
        fresh=[v.digest() for v in current.objects[n:]]
        views=[(geometry,prior.root,lambda i,j:prior.tree.values[i,j]),
               (omega_geometry,omega.root,lambda i,j:omega.tree.values[i,j])]
        a,b=edit_frontiers(n,edits,fresh,views)
        require(a[1]==current.root and b[1]==checked.root,'different chronological updates')
        frontiers=[a[0],b[0]]
    data,out=splice(identities,source_type,endorsement,parent,n,edits,fresh,len(current.objects),frontiers)
    return data,out+checked.root,dict(old=n,changed=len(edits),fresh=len(fresh),frontier=[len(v)//32 for v in frontiers])
