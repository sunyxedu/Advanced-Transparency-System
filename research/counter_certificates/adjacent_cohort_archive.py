"""Packed, reloadable history of short-ID partitions, their bound full keys, posting hashes and adjacency facts."""

from dataclasses import dataclass
from struct import pack

from adjacent_cohort_index import SmallSession,State,row
from cochange_merkle_map import EMPTY,Ref
from monotone_graph import Reader
from ownerless_cochange import Locator
from packed_digit_runs import require
from validity_history import Births


def width(n):
    return max(1,(n.bit_length()+7)//8)


def dump(archive):
    member,group = set(),set()
    def collect(ref,top):
        keep = group if top else member
        if ref==EMPTY or ref in keep:
            return
        keep.add(ref)
        l,k,v,r = archive.store[ref]
        collect(l,top)
        collect(r,top)
        if top:
            collect(Ref.read(v),False)
    for state in archive.states:
        collect(state.groups,True)
    facts = {}
    for k,history in archive.log.items():
        for _,neighbor,head in history:
            facts[row(k,neighbor,head)] = k,neighbor,head
    used = sorted({archive.store[r][2] for r in member})
    groups = len(archive.locator.parents)
    dims = len(archive.ids),groups,len(archive.states),len(used),len(member),len(group)
    dk,dg,de,dr,dm,dt = map(width,dims)
    out = bytearray(b'CAstore1'+pack('>6Q',*dims))
    def put(i,w):
        out.extend(i.to_bytes(w,'big'))
    for k,slot in sorted(archive.ids.items(),key=lambda it:it[1]):
        put(k,32)
        put(archive.locator.first[slot],de)
        put(archive.locator.current[slot],dg)
    for g in range(groups):
        epoch,parent = archive.locator.parents[g]
        put(epoch,de)
        put(0 if parent is None else parent+1,dg)
    for h in used:
        k,neighbor,head = facts[h]
        put(archive.ids[k],dk)
        put(0 if neighbor is None else archive.ids[neighbor]+1,dk)
        out.extend(head)
    row_ids = {v:i for i,v in enumerate(used)}
    def nodes(table,top,sub=None):
        ids = {EMPTY:0}
        w = dt if top else dm
        for ref in sorted(table,key=lambda v:(v.height,v.digest)):
            l,k,v,r = archive.store[ref]
            put(ids[l],w);put(ids[r],w)
            if top:
                put(k,dg);put(sub[Ref.read(v)],dm)
            else:
                require(archive.ids[facts[v][0]]==k,'original key does not map to its authentic short slot')
                put(row_ids[v],dr)
            out.extend(ref.digest)
            ids[ref] = len(ids)
        return ids
    members = nodes(member,False)
    roots = nodes(group,True,members)
    for state in archive.states:
        put(state.count,dk)
        put(0 if state.minimum is None else archive.ids[state.minimum]+1,dk)
        put(roots[state.groups],dt)
    return bytes(out),dict(keys=dims[0],groups=groups,distinct_row_preimages=len(used),
                           member_versions=len(member),group_versions=len(group),bytes=len(out))


@dataclass
class Loaded:
    store: dict
    states: list
    facts: dict
    ids: dict
    locator: Locator
    birth_tree: Births

    def opening(self,key,epoch):
        require(0<=epoch<len(self.states),'unknown historical cutoff')
        state = self.states[epoch]
        if state.minimum is None or key<state.minimum:
            return None,[]
        k = key
        if k not in self.ids or self.locator.first[self.ids[k]]>epoch:
            k,_ = self.birth_tree.neighbors(key,epoch+1)
        slot = self.ids[k]
        gid = self.locator.at(slot,epoch)
        session = SmallSession(store=self.store)
        group = Ref.read(session.find(state.groups,gid))
        actual,after,head = self.facts[session.find(group,slot)]
        require(actual==k,'wrong registered old key')
        return [k,slot,gid,after,head],session.emitted


def load(data):
    r = Reader(data)
    require(r.take(8)==b'CAstore1','wrong short-ID archive')
    dims = [r.number(8) for _ in range(6)]
    D,G,E,F,M,T = dims
    dk,dg,de,dr,dm,dt = map(width,dims)
    keys = []
    where = Locator({},0)
    for i in range(D):
        keys.append(r.number(32))
        when,g = r.number(de),r.number(dg)
        require(when<E and g<G,'invalid historical placement')
        where.first[i],where.current[i] = when,g
    ids = {k:i for i,k in enumerate(keys)}
    require(len(ids)==D,'duplicate registered route')
    for i in range(G):
        birth,parent = r.number(de),r.number(dg)
        require(birth<E and parent<=i and (not parent or where.parents[parent-1][0]<birth),'invalid cohort ancestry')
        where.parents[i] = birth,(parent-1 if parent else None)
    facts = {}
    values = []
    for _ in range(F):
        i,nxt = r.number(dk),r.number(dk)
        require(i<D and nxt<=D,'invalid historical row reference')
        k,after,head = keys[i],(keys[nxt-1] if nxt else None),r.take(32)
        value = row(k,after,head)
        require(value not in facts,'repeated immutable posting row')
        facts[value] = k,after,head
        values.append((i,value))
    session = SmallSession(store={})
    def nodes(count,top,sub=None):
        refs = [EMPTY]
        w = dt if top else dm
        for _ in range(count):
            a,b = r.number(w),r.number(w)
            require(a<len(refs) and b<len(refs),'noncausal archived node pointers')
            if top:
                k,j = r.number(dg),r.number(dm)
                require(k<G and 0<j<len(sub),'invalid group member map')
                val = sub[j].wire()
            else:
                j = r.number(dr)
                require(j<len(values),'missing archived bound row')
                k,val = values[j]
            ref = session.make(refs[a],k,val,refs[b])
            require(ref.digest==r.take(32),'corrupt versioned native digest')
            refs.append(ref)
        return refs
    members = nodes(M,False)
    roots = nodes(T,True,members)
    states = []
    for _ in range(E):
        count,first,idx = r.number(dk),r.number(dk),r.number(dt)
        require(count<=D and first<=count and idx<len(roots) and bool(first)==bool(count),'incorrect old header')
        states.append(State(count,keys[first-1] if first else None,roots[idx]))
    r.done()
    ordered = sorted(ids)
    return Loaded(session.store,states,facts,ids,where,Births(ordered,[where.first[ids[k]] for k in ordered]))
