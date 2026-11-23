"""Repair an original chronological raw/semantic projection from reusable prefix words. Origin checks are separate."""

from array import array
from hashlib import sha256
from itertools import islice
from ct_semantic_index import key_bytes,varint
from compact_manifest_projection import natural
from monotone_graph import Reader
from packed_digit_runs import require
from pascal_source_sheets import CoordinateSystem
from prefix_moment_archive import G,P,MomentArchive,restore_positions,transform

RADIX=1<<32


def encode_names(names):
    keys=sorted(set(names))
    require(all(key_bytes(k) for k in keys),'invalid original mapping key')
    data=b''.join(varint(len(k))+k for k in keys)
    require(len(data)<RADIX-1,'individual mapping exceeds registered row length')
    return data


def decode_names(data):
    r=Reader(data);keys=[]
    while r.at<len(data):
        k=r.take(natural(r))
        require(key_bytes(k) and (not keys or keys[-1]<k),'noncanonical repaired mapping')
        keys.append(k)
    return keys


def tags(data):
    if not data:return (0,0,0,0,0)
    h=sha256(b'TLRowKey1'+data).digest()
    return (len(data)*RADIX+int.from_bytes(h[:4],'big'),
            *(int.from_bytes(h[i:i+7],'big') for i in range(4,32,7)))


def symbols(data):
    return [int.from_bytes(data[i:i+7],'little') for i in range(0,len(data),7)]


def raw_fields(h):
    require(type(h) is bytes and len(h)==32,'incorrect original raw digest')
    value=int.from_bytes(h,'little');parts=[]
    for _ in range(4):
        value,lo=divmod(value,P);parts.append(lo)
    return (*parts,value)


def polynomial(roots):
    c=[1]
    for a in roots:
        c=[(v-a*w)%P for v,w in zip([0,*c],[*c,0],strict=True)]
    return c


def eval_poly(c,x):
    y=0
    for v in reversed(c):y=(y*x+v)%P
    return y


def recurrence(seq):
    c=[1];previous=[1];length=0;gap=1;last=1
    for j,s in enumerate(seq):
        discrepancy=(s+sum(c[t]*seq[j-t] for t in range(1,length+1)))%P
        if not discrepancy:gap+=1;continue
        saved=c.copy()
        factor=discrepancy*pow(last,-1,P)%P
        c.extend([0]*max(0,len(previous)+gap-len(c)))
        for k,v in enumerate(previous):c[k+gap]=(c[k+gap]-factor*v)%P
        if 2*length<=j:
            length=j+1-length;previous=saved;last=discrepancy;gap=1
        else:gap+=1
    return list(reversed(c[:length+1]))


def locate(delta,holes,budget,n):
    kill=polynomial([pow(G,i,P) for i in holes])
    require(len(delta)>=len(holes)+2*budget,'too few locator words')
    filtered=[sum(v*delta[j+k] for k,v in enumerate(kill))%P for j in range(2*budget)]
    c=recurrence(filtered)
    require(len(c)<=budget+1,'locator exceeds the claimed error radius')
    if len(c)==1:return set()
    found=set();a=1
    for i in range(n):
        if not eval_poly(c,a):found.add(i)
        a=a*G%P
    require(len(found)==len(c)-1 and found.isdisjoint(holes),'singular or out-of-range locator')
    return found


class Vandermonde:
    def __init__(self,positions,*,native=True):
        self.ids=sorted(positions)
        require(all(type(i) is int and 0<=i<P-1 for i in self.ids) and all(a<b for a,b in zip(self.ids,self.ids[1:])),
                'repeated or unsupported Vandermonde coordinate')
        self.fast=native and len(self.ids)>=16
        if self.fast:return
        xs=[pow(G,i,P) for i in self.ids]
        self.d=list(reversed(polynomial(xs)))
        derivative=[j*self.d[j]%P for j in range(1,len(self.d))]
        self.points=[pow(a,-1,P) for a in xs]
        self.scale=[-a*pow(eval_poly(derivative,z),-1,P)%P for a,z in zip(xs,self.points,strict=True)]

    def solve(self,moments):
        n=len(self.ids)
        require(len(moments)>=n,'too few erasure words')
        if self.fast:return list(restore_positions(self.ids,moments))
        numerator=[sum(self.d[j]*moments[k-j] for j in range(k+1))%P for k in range(n)]
        return [v*eval_poly(numerator,z)%P for v,z in zip(self.scale,self.points,strict=True)]


def difference(source,estimate):
    n=len(source);vals=transform(array('Q',estimate),0,0,n)
    return [(x-y)%P for x,y in zip(source,vals,strict=True)]


def stream_difference(source,values,*,coords=None,needed=None):
    r=len(source) if needed is None else needed
    diff=list(source) if coords is None else coords.moments(source,r)
    if not r:return diff
    values=iter(values);at=0
    while block:=array('Q',islice(values,max(256,2*r))):
        sums=transform(block if coords is None else coords.block(block,at),at,0,r)
        for j,v in enumerate(sums):diff[j]=(diff[j]-v)%P
        at+=len(block)
    return diff

def repair_column(source,known,positions,solver=None):
    solver=solver or Vandermonde(positions)
    if not solver.ids:return list(known)
    masked=array('Q',known)
    for i in solver.ids:masked[i]=0
    got=solver.solve(difference(source[:len(solver.ids)],masked))
    for i,v in zip(solver.ids,got,strict=True):masked[i]=v
    return masked


class BlobSheets:
    def __init__(self,capacity):
        self.tags=[MomentArchive(capacity) for _ in range(5)]
        self.data=MomentArchive(capacity)
        self.offsets=[0]

    def add(self,data):
        if not data:return
        require(all(type(v) is bytes and len(v)<RADIX-1 for v in data),'unsupported original byte length')
        words=[symbols(row) for row in data]
        fields=list(zip(*(tags(v) for v in data),strict=True))
        archives=[*self.tags,self.data];marks=[a.mark() for a in archives];old=len(self.offsets)
        try:
            for a,v in zip(self.tags,fields,strict=True):a.extend(v)
            self.data.extend(x for row in words for x in row)
            for row in words:self.offsets.append(self.offsets[-1]+len(row))
        except BaseException:
            del self.offsets[old:]
            for a,m in zip(archives,marks,strict=True):a.restore(m)
            raise

    def sheet(self,n,*,location,lanes,payload):
        require(0<=n<len(self.offsets) and 0<=lanes<=5 and 0<=payload<=self.offsets[n],'invalid public repair envelope')
        return dict(tags=[list(a.prefix(n,location)[0]) for a in self.tags[:lanes]],
                    payload=list(self.data.prefix(self.offsets[n],payload)[0]))


class RepairStore:
    def __init__(self,capacity):
        self.labels=BlobSheets(capacity)
        self.leaves=[MomentArchive(capacity) for _ in range(5)]
        self.first_carry=None

    def append(self,bodies,labels):
        data=[encode_names(names) for names in labels]
        require(len(bodies)==len(data),'incomplete source rows')
        if not data:return
        origin=[raw_fields(h) for h in bodies]
        marks=[a.mark() for a in self.leaves]
        first=self.first_carry
        try:
            if first is None:
                first=next((len(self.labels.offsets)-1+i for i,v in enumerate(origin) if v[4]),None)
            for a,v in zip(self.leaves,zip(*origin,strict=True),strict=True):a.extend(v)
            self.labels.add(data)
        except BaseException:
            for a,m in zip(self.leaves,marks,strict=True):a.restore(m)
            raise
        self.first_carry=first

    def publish(self,n,*,erasures,errors,lanes,payload,raw,raw_errors=0):
        require(0<=erasures<=n and 0<=errors<=n-erasures and 0<=raw<=n,'invalid repair counts')
        out=self.labels.sheet(n,location=erasures+2*errors,lanes=lanes,payload=payload)
        require(0<=raw_errors<=n-raw,'invalid raw substitution radius')
        cols=4+int(self.first_carry is not None and self.first_carry<n)
        out['raw']=[list(a.prefix(n,raw+2*raw_errors)[0]) for a in self.leaves[:cols]]
        return out


def locate_rows(guesses,holes,budget,tag_sheet,*,known_lengths=None,byte_limit=1<<30,qpascal=False):
    n=len(guesses);holes=set(holes);needed=len(holes)+2*budget
    require(all(type(i) is int and 0<=i<n for i in holes) and type(budget) is int and 0<=budget<=n-len(holes) and
            0<=len(tag_sheet)<=5 and (tag_sheet or known_lengths is not None and not budget),
            'invalid semantic erasure set')
    require(all(type(v) is bytes for v in guesses),'non-byte candidate')
    coords=CoordinateSystem(n,qpascal)
    deltas=[coords.moments(v,needed) for v in tag_sheet]
    if needed and deltas:
        batch=max(256,needed*2)
        for start in range(0,n,batch):
            local=[tags(v) for v in guesses[start:start+batch]]
            for lane,delta in enumerate(deltas):
                part=transform(coords.block((row[lane] for row in local),start),start,0,needed)
                for j,x in enumerate(part):delta[j]=(delta[j]-x)%P
    bad=set(holes)
    for diff in deltas:bad.update(locate(diff,holes,budget,n))
    require(len(bad)<=len(holes)+budget,'too many different original rows')
    solver=Vandermonde(bad);recovered={i:[] for i in solver.ids}
    previous={i:tags(guesses[i]) for i in bad}
    for lane,diff in enumerate(deltas):
        for i,adjust in zip(solver.ids,coords.unweight(solver.ids,solver.solve(diff)),strict=True):
            recovered[i].append((previous[i][lane]+adjust)%P)
    if known_lengths is None:lengths=[recovered[i][0]//RADIX if i in bad else len(v) for i,v in enumerate(guesses)]
    else:
        lengths=known_lengths
        require(len(lengths)==n and all(type(l) is int and 0<=l<RADIX-1 and
                (i in bad or l==len(guesses[i])) for i,l in enumerate(lengths)),'invalid original lengths')
    require(sum(lengths)<=byte_limit,'repaired source exceeds expanded length bound')
    return lengths,bad,recovered


def decoded_bytes(guesses,holes,budget,tag_sheet,payload_sheet,*,known_lengths=None,byte_limit=1<<30,qpascal=False):
    lengths,bad,recovered=locate_rows(guesses,holes,budget,tag_sheet,known_lengths=known_lengths,byte_limit=byte_limit,qpascal=qpascal)
    if not bad:
        return list(guesses),dict(suspect=[],payload_words=0,extent_words=sum((v+6)//7 for v in lengths))
    positions=[];total=0
    for i,l in enumerate(lengths):
        w=(l+6)//7
        if i in bad:positions.extend(range(total,total+w))
        total+=w
    t=len(positions)
    require(len(payload_sheet)>=t,'incomplete common payload prefix')
    def known_words():
        for i,v in enumerate(guesses):
            if i in bad:yield from (0 for _ in range((lengths[i]+6)//7))
            else:yield from symbols(v)
    coords=CoordinateSystem(total,qpascal)
    diff=stream_difference(payload_sheet[:t],known_words(),coords=coords,needed=t)
    fixed=coords.unweight(positions,Vandermonde(positions).solve(diff))
    at=0;out=[]
    for i,l in enumerate(lengths):
        if i in bad:
            cnt=(l+6)//7;v=fixed[at:at+cnt];at+=cnt
            require(all(x<1<<56 for x in v),'invalid repaired character data')
            data=b''.join(int(x).to_bytes(7,'little') for x in v)
            require(not any(data[l:]),'noncanonical final repair word')
            row=data[:l]
            require(not tag_sheet or tuple(recovered[i])==tags(row)[:len(tag_sheet)],'repaired row header mismatch')
            out.append(row)
        else:out.append(guesses[i])
    return out,dict(suspect=sorted(bad),payload_words=len(positions),extent_words=total)


def decoded_labels(guesses,holes,budget,tag_sheet,payload_sheet,*,byte_limit=1<<30,qpascal=False):
    data,stats=decoded_bytes([encode_names(v) for v in guesses],holes,budget,tag_sheet,payload_sheet,byte_limit=byte_limit,qpascal=qpascal)
    return [decode_names(v) for v in data],stats


def decoded_raw(known,sheet,errors=0,*,qpascal=False):
    require(len(sheet) in (4,5) and type(errors) is int and errors>=0,'invalid raw repair width')
    holes={i for i,v in enumerate(known) if v is None}
    needed=len(holes)+2*errors
    if not needed:return list(known)
    sources=[raw_fields(h) if h is not None else (0,)*5 for h in known]
    # A stale candidate can contain a carry even when the true carry plane is zero.
    original=list(sheet)
    if errors and len(sheet)==4:original.append([0]*min(needed,len(known)) if qpascal else [0]*needed)
    bad=set(holes);deltas=[];coords=CoordinateSystem(len(known),qpascal)
    for c,values in enumerate(original):
        diff=stream_difference(values[:needed],(row[c] for row in sources),coords=coords,needed=needed)
        deltas.append(diff)
        if errors:bad.update(locate(diff,holes,errors,len(known)))
    require(len(bad)<=len(holes)+errors,'too many stale original hashes')
    solver=Vandermonde(bad);parts={i:[] for i in solver.ids}
    for c,delta in enumerate(deltas):
        for i,adjust in zip(solver.ids,coords.unweight(solver.ids,solver.solve(delta)),strict=True):
            parts[i].append((sources[i][c]+adjust)%P)
    out=list(known)
    for i,limbs in parts.items():
        value=0
        for d in reversed(limbs):value=value*P+d
        require(value.bit_length()<=256,'invalid restored raw leaf')
        out[i]=value.to_bytes(32,'little')
    return out
