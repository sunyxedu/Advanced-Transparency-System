"""Check delayed activation, genuine short tickets, missing records and cross-branch custody."""

from collections import Counter
from dataclasses import replace

from epoch_owner_timing import (Auditor, appointment, authorized_slot, calendar, closure, fallback_slot, hashed,
                               header, hold, merkle, path, ready_cover, row_vector, slot_for, slot_hash, slots,
                               ticket, verify_ticket)


def rejects(f):
    try:
        f()
    except (ValueError,TypeError,IndexError,KeyError):
        return
    raise AssertionError('false scheduled origin accepted')


class Replay:
    """A publisher uses ordinary whole-vector roots. An independent auditor uses timed joins."""
    def __init__(self,scope,bucket,raw,salt,*,auditor=None):
        self.scope,self.bucket,self.raw,self.salt=scope,bucket,raw,salt
        self.auditor=Auditor(scope) if auditor is None else auditor
        self.tips,self.rows,self.tables,self.closed={},{},{},{}
        self.counts=Counter()

    def advance(self,t,*,negative=False):
        scheduled,work=calendar(t)
        rows=[]
        for coord in scheduled:
            kind,e,s,i=coord
            if kind=='announce':
                v=self.salt(e,s)
            elif kind in ('atom','cell'):
                v=self.bucket(e,s,i)
                if kind=='atom':
                    self.closed[e,s]=header(self.scope,e,s,b'',v,b'',b'')
            else:
                salt=self.salt(e,s)
                values=[slot_hash(self.scope,e,s,salt,i,self.bucket(e,s,i)) for i in range(slots(s))]
                self.tables[e,s]=values
                v=header(self.scope,e,s,salt,merkle(values),self.closed[e-s//2,s//2],self.closed[e,s//2])
                self.closed[e,s]=v
            rows.append((coord,v))
        raw_n,raw=self.raw(t)
        if negative and len(rows)>1:
            before=self.auditor.previous
            rejects(lambda: self.auditor.accept(t,raw_n,raw,rows[:-1]))
            rejects(lambda: self.auditor.accept(t,raw_n,raw,[*rows,rows[-1]]))
            for j,(c,_) in enumerate(rows):
                if c[0]=='close':
                    swapped=[*rows[:j],(c,bytes(32)),*rows[j+1:]]
                    rejects(lambda: self.auditor.accept(t,raw_n,raw,swapped))
                    self.counts['forged_closures']+=1
            assert self.auditor.previous==before and self.auditor.epoch==t-1
        tip=self.auditor.accept(t,raw_n,raw,rows)
        cov=ready_cover(t)
        assert tip.forest==merkle([self.closed[c] for c in cov])
        cursor=0
        for e,s in cov:
            assert e-s==cursor and closure(e,s)<=t
            cursor=e
        assert cursor==t and max(Counter(s for e,s in cov).values())<=3
        assert len(work)<=t.bit_length() and len(rows)<=3*t.bit_length()+1
        if t>1:
            assert tip.previous==self.tips[t-1].digest()
        self.rows[t],self.tips[t]=rows,tip
        self.counts['actual_release_records']+=len(rows)
        self.counts['scheduled_internal_joins']+=len(work)
        self.counts['peak_release_records']=max(self.counts['peak_release_records'],len(rows))
        self.counts['peak_stored_batch_roots']=max(self.counts['peak_stored_batch_roots'],
            sum(len(words) for _,words in self.auditor.jobs.values()))

    def packets(self,e,s,key):
        if s==1:
            return [ticket(self.tips[e],self.rows[e],('atom',e,1,0))]
        salt=self.salt(e,s)
        i=slot_for(salt,key,s)
        when=appointment(e,s,i)
        return [ticket(self.tips[e],self.rows[e],('announce',e,s,0)),
                ticket(self.tips[when],self.rows[when],('cell',e,s,i))]

    def fallback(self,t,end,span,key,*,index=None):
        cover=ready_cover(t)
        idx=next(i for i,(e,s) in enumerate(cover) if e-s<=end-span and end<=e)
        e,s=cover[idx]
        chain=[]
        while s>1:
            salt=self.salt(e,s)
            chain.append((salt,merkle(self.tables[e,s]),self.closed[e-s//2,s//2],self.closed[e,s//2]))
            if (e,s)==(end,span):
                break
            if end<=e-s//2:
                e-=s//2
            s//=2
        if s==1:
            chain.append((b'',self.bucket(e,1,0),b'',b''))
        i=0 if s==1 else (slot_for(salt,key,s) if index is None else index)
        table_path=[] if s==1 else path(self.tables[e,s],i)
        heads=[self.closed[c] for c in cover]
        return idx,path(heads,idx),chain,self.bucket(e,s,i),table_path


def check():
    scope=hashed(b'epoch-timing-test',0)
    base=lambda t:(t,hashed(b'raw',t))
    salt=lambda e,s:hashed(b'salt',e,s)
    catalog=lambda e,s,i:hashed(b'contents',e,s,i)
    log=Replay(scope,catalog,base,salt)
    for t in range(1,1025):
        log.advance(t,negative=True)
    e,s,key=256,256,b'a genuinely monitored identity'
    announce,issued=log.packets(e,s,key)
    i=slot_for(announce[0],key,s)
    when=appointment(e,s,i)
    needed={u:log.tips[u] for u in (e,when)}
    assert authorized_slot(log.tips[e+s],needed,e,s,key,[announce,issued])==catalog(e,s,i)
    assert authorized_slot(log.tips[1024],needed,e,s,key,[announce,issued])==catalog(e,s,i)
    rejects(lambda: authorized_slot(log.tips[when],needed,e,s,key,[announce,issued]))
    rejects(lambda: authorized_slot(log.tips[1024],{e:log.tips[e]},e,s,key,[announce,issued]))
    rejects(lambda: verify_ticket(log.tips[when+1],('cell',e,s,i),issued))
    rejects(lambda: authorized_slot(log.tips[1024],needed,e,s,key,[announce,(bytes(32),issued[1])]))
    rejects(lambda: authorized_slot(log.tips[1024],needed,e,s,key,[(bytes(32),announce[1]),issued]))
    alternate=replace(log.tips[when],scope=hashed(b'other',0))
    rejects(lambda: authorized_slot(log.tips[1024],{**needed,when:alternate},e,s,key,[announce,issued]))
    # A correctly formatted but unaccepted alternate older head can deceive
    # a caller who omits the ordinary historical gossip/custody check.
    coord=('cell',e,s,i)
    fake_rows=[(c,bytes(32) if c==coord else v) for c,v in log.rows[when]]
    fake=replace(log.tips[when],batch=merkle(row_vector(scope,when,fake_rows)))
    bad_ticket=ticket(fake,fake_rows,coord)
    assert authorized_slot(log.tips[1024],{**needed,when:fake},e,s,key,[announce,bad_ticket])==bytes(32)
    rejects(lambda: hold(fake,scope,log.tips[when].digest()))
    fb=log.fallback(1024,e,s,key)
    assert fallback_slot(log.tips[1024],e,s,key,fb)==catalog(e,s,i)
    rejects(lambda: fallback_slot(log.tips[when],e,s,key,fb))
    # Even a 1,024-release watcher needs only the two specified truthful heads
    # for this single past catalogue. A signer fork with the same scope must be
    # rejected by the surrounding gossip/consistency rule before inserting a pin.
    return dict(epochs=len(log.tips),proved_slot=i,slot_epoch=when,**log.counts)


if __name__=='__main__':
    print(check())
