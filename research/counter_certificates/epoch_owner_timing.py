"""Fixed real-epoch appointments for streaming and closing an immutable transparency catalogue."""

from dataclasses import dataclass

from owner_bucket_bridges import hashed, word
from packed_digit_runs import require


def slots(span):
    require(span>0 and not span & (span-1), 'expected a dyadic epoch count')
    units = max(1, span // (span.bit_length() ** 2))
    return 1 << (units.bit_length()-1)


def slot_for(salt, key, span):
    return int.from_bytes(hashed(b'EtRoute1',salt,key),'big') & (slots(span)-1)


def appointment(end, span, i):
    require(end>=span and not end%span and 0<=i<slots(span), 'invalid epoch slot')
    return end if span==1 else end + span//2 + i


def closure(end, span):
    return end if span==1 else end+span


def calendar(t):
    """Output wire records and local binary joins for exactly one real original release."""
    require(t>=1, 'invalid publication date')
    rows = [('atom',t,1,0)]
    joins = []
    for j in range(1,t.bit_length()):
        s = 1 << j
        k = slots(s)
        if t%s==0:
            rows.append(('announce',t,s,0))
            if t>=2*s:
                rows.append(('close',t-s,s,0))
        e = (t-s//2)//s*s
        if e<s:
            continue
        offset = t-e-s//2
        if 0<=offset<k:
            rows.append(('cell',e,s,offset))
        if k<=offset<2*k-1:
            joins.append((e,s,2*k-1-offset))
    return tuple(rows),tuple(joins)


def ready_cover(t):
    """Immediate historical decomposition; a provisional catalogue cannot serve a query."""
    require(t>=0, 'negative historic epoch')
    result = []
    def visit(end,s):
        if closure(end,s)<=t:
            result.append((end,s))
            return
        visit(end-s//2,s//2)
        visit(end,s//2)
    position=0
    for j in reversed(range(t.bit_length())):
        if (t>>j)&1:
            s=1<<j
            position+=s
            visit(position,s)
    return result


def pair(left,right):
    return hashed(b'EtPair01',left,right)


def merkle(words):
    require(words and all(word(x) for x in words),'empty or invalid digest array')
    if len(words)==1:
        return words[0]
    m=len(words)//2
    return pair(merkle(words[:m]),merkle(words[m:]))


def path(words,index):
    require(0<=index<len(words),'illegal position')
    out=[]
    while len(words)>1:
        m=len(words)//2
        if index<m:
            out.append(merkle(words[m:]))
            words=words[:m]
        else:
            out.append(merkle(words[:m]))
            words=words[m:]
            index-=m
    return out


def lift(n,i,h,other):
    require(0<=i<n and word(h) and all(word(x) for x in other),'bad original audit path')
    directions=[]
    while n>1:
        m=n//2
        directions.append(i<m)
        if i<m:
            n=m
        else:
            i,n=i-m,n-m
    require(len(directions)==len(other),'wrong audit path length')
    for left,sibling in reversed(list(zip(directions,other))):
        h=pair(h,sibling) if left else pair(sibling,h)
    return h


@dataclass(frozen=True)
class Tip:
    scope: bytes
    epoch: int
    raw_size: int
    raw: bytes
    batch: bytes
    forest: bytes
    previous: bytes

    def digest(self):
        return hashed(b'EtHead01',self.scope,self.epoch,self.raw_size,self.raw,self.batch,self.forest,self.previous)


def row_hash(scope,t,coordinate,value):
    return hashed(b'EtRow001',scope,t,coordinate,value)


def wire_index(t,coordinate):
    kind,e,s,i=coordinate
    require(s>0 and not s & (s-1) and e>=s and not e%s,'invalid timed coordinate')
    j=s.bit_length()-1
    require(j<t.bit_length(),'directory exceeds time horizon')
    if kind=='atom':
        require(s==1 and e==t and i==0,'different real atomic release')
        return 0
    require(s>1,'invalid non-atomic catalogue')
    if kind=='announce':
        require(e==t and i==0,'wrong announcement date')
        return 4*j
    if kind=='close':
        require(closure(e,s)==t and i==0,'wrong closure date')
        return 4*j+1
    require(kind=='cell' and appointment(e,s,i)==t,'wrong assigned ticket appointment')
    return 4*j+2


def row_vector(scope,t,rows):
    empty=hashed(b'EtNoRow1',scope,t)
    vector=[empty]*(4*t.bit_length())
    for coord,v in rows:
        i=wire_index(t,coord)
        require(vector[i]==empty,'duplicate scheduled wire position')
        vector[i]=row_hash(scope,t,coord,v)
    return vector


def slot_hash(scope,end,span,salt,i,value):
    return hashed(b'EtSlot01',scope,end,span,salt,i,value)


def header(scope,end,span,salt,table,left,right):
    return hashed(b'EtReady1',scope,end,span,salt,table,left,right)


class Auditor:
    """Finish at most one stored array join per active height per epoch, without future roots."""
    def __init__(self,scope):
        require(word(scope),'invalid bound source scope')
        self.scope=scope
        self.epoch=self.size=self.joins=0
        self.jobs={}
        self.closed={}
        self.previous=hashed(b'EtGenesis',scope)

    def accept(self,t,raw_size,raw,rows):
        require(t==self.epoch+1 and raw_size>=self.size and word(raw),'stale or invalid raw source epoch')
        expected,work=calendar(t)
        require(tuple(tuple(coord) for coord,_ in rows)==expected and all(word(v) for _,v in rows),
                'skipped, duplicated, substituted or unscheduled epoch record')
        # Check every incoming closure and prepare changes before mutating the
        # accepted history. A rejected draft can be replaced with the true one.
        append,finish,issue,computed=[],[],[],[]
        for coord,value in rows:
            kind,e,s,i=coord
            if kind=='announce':
                issue.append(((e,s),value))
            elif kind=='atom':
                finish.append(((e,s),header(self.scope,e,s,b'',value,b'',b'')))
            elif kind=='cell':
                salt,words=self.jobs[e,s]
                target=slots(s)+i
                require(target not in words,'duplicate staged slot')
                append.append((words,target,slot_hash(self.scope,e,s,salt,i,value)))
            else:
                salt,words=self.jobs[e,s]
                require(1 in words,'premature directory closure')
                current=header(self.scope,e,s,salt,words[1],self.closed[e-s//2,s//2],self.closed[e,s//2])
                require(value==current,'final root disagrees with the gossiped material')
                finish.append(((e,s),current))
        for e,s,p in work:
            words=self.jobs[e,s][1]
            require(p not in words and 2*p in words and 2*p+1 in words,'incomplete projected vector')
            computed.append((words,p,pair(words[2*p],words[2*p+1])))
        batch=merkle(row_vector(self.scope,t,rows))
        for date,salt in issue:
            self.jobs[date]=salt,{}
        for words,i,value in (*append,*computed):
            words[i]=value
        for date,value in finish:
            self.closed[date]=value
            self.jobs.pop(date,None)
        forest=merkle([self.closed[coord] for coord in ready_cover(t)])
        self.epoch,self.size=t,raw_size
        self.joins+=len(work)
        tip=Tip(self.scope,t,raw_size,raw,batch,forest,self.previous)
        self.previous=tip.digest()
        return tip


def ticket(tip, rows, coord):
    expected,_=calendar(tip.epoch)
    require(tuple(tuple(c) for c,_ in rows)==expected and coord in expected,'wrong ticket calendar')
    i=wire_index(tip.epoch,coord)
    hashes=row_vector(tip.scope,tip.epoch,rows)
    require(merkle(hashes)==tip.batch,'wrong ticket source batch')
    return rows[expected.index(coord)][1], path(hashes,i)


def verify_ticket(tip,coord,packet):
    i=wire_index(tip.epoch,coord)
    value,proof=packet
    h=row_hash(tip.scope,tip.epoch,coord,value)
    require(lift(4*tip.epoch.bit_length(),i,h,proof)==tip.batch,'invalid earlier short-batch opening')
    return value


def hold(tip,scope,accepted_gossip_digest):
    """Only the installed original auditor/gossip policy supplies the accepted digest."""
    require(tip.scope==scope and tip.digest()==accepted_gossip_digest,'unaccepted or forked historical checkpoint')
    return tip


def fallback_slot(latest,end,span,key,proof,*,index=None):
    """Use only the currently accepted head, including after an unanswered appointment."""
    require(closure(end,span)<=latest.epoch,'provisional fallback catalogue')
    top_i,top_path,chain,value,slot_path=proof
    cover=ready_cover(latest.epoch)
    require(0<=top_i<len(cover),'wrong current peak')
    e,s=cover[top_i]
    require(e-s<=end-span and end<=e and chain,'target not under live peak')
    expected=None
    for level,(salt,table,left,right) in enumerate(chain):
        current=header(latest.scope,e,s,salt,table,left,right)
        if level==0:
            require(lift(len(cover),top_i,current,top_path)==latest.forest,'wrong current ready forest')
        else:
            require(current==expected,'false historical catalogue header')
        if (e,s)==(end,span):
            require(level+1==len(chain) and word(value),'noncanonical endpoint proof')
            if s==1:
                require(value==table and not slot_path,'wrong original atomic slot')
            else:
                i=slot_for(salt,key,s) if index is None else index
                leaf=slot_hash(latest.scope,e,s,salt,i,value)
                require(lift(slots(s),i,leaf,slot_path)==table,'false ordinarily opened bucket')
            return value
        require(s>span,'missing correct older catalogue')
        half=s//2
        if end<=e-half:
            expected,left_end=left,e-half
        else:
            expected,left_end=right,e
        e,s=left_end,half
    raise ValueError('incomplete path to the old published catalogue')


def authorized_slot(latest,old_tips,end,span,key,packets):
    """old_tips are already authenticated by this owner or its original auditor policy."""
    require(closure(end,span)<=latest.epoch,'a provisional catalogue cannot answer historic queries')
    if span==1:
        pin=old_tips[end]
        require(pin.scope==latest.scope and pin.epoch==end and len(packets)==1,'different source or atom')
        return verify_ticket(pin,('atom',end,1,0),packets[0])
    announce=old_tips[end]
    require(announce.scope==latest.scope and announce.epoch==end and len(packets)==2,'wrong source or announcement')
    salt=verify_ticket(announce,('announce',end,span,0),packets[0])
    i=slot_for(salt,key,span)
    date=appointment(end,span,i)
    issued=old_tips[date]
    require(issued.scope==latest.scope and issued.epoch==date,'wrong original ticket checkpoint')
    return verify_ticket(issued,('cell',end,span,i),packets[1])
