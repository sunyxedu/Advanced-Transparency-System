"""Verify a historical contiguous positional range from real Go static tiles or a detached RFC frontier."""

from base64 import b64encode
from collections import defaultdict
from dataclasses import dataclass,field
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import pack
import subprocess

import requests
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_source_batch import aligned_widths


ORIGIN='https://sum.golang.org/'
B=256


def tile(level,number,width=B):
    require(level>=-1 and number>=0 and 1<=width<=B,'invalid static tile coordinate')
    parts=[f'{number%1000:03}']
    while number>=1000:
        number//=1000;parts.append(f'x{number%1000:03}')
    return 'tile/8/'+('data' if level<0 else str(level))+'/'+('/'.join(reversed(parts)))+('' if width==B else f'.p/{width}')


class Store:
    """Physically preserve untrusted HTTP objects and status. Logical cold readers charge the full reply again."""
    def __init__(self,path,online):
        self.path=path;self.online=online;self.http=requests.Session()
    def get(self,name,start=None,stop=None):
        require(re.fullmatch(r'tile/8/(data|[0-9]+)/(?:x[0-9]{3}/)*[0-9]{3}(?:\.p/[1-9][0-9]*)?',name) is not None,
                'invalid deployed tile path')
        target=self.path/(name+('.object' if start is None else f'.bytes-{start}-{stop}'))
        meta=target.with_name(target.name+'.json')
        if not target.exists() or not meta.exists():
            require(self.online,'missing archived HTTP reply '+str(target))
            headers={'Accept-Encoding':'identity'}
            if start is not None:headers['Range']=f'bytes={start}-{stop-1}'
            response=self.http.get(ORIGIN+name,headers=headers,timeout=25,allow_redirects=False)
            response.raise_for_status();raw=response.content;require(0<len(raw)<=32<<20,'oversized or empty static body')
            info=dict(path=name,status=response.status_code,length=len(raw),sha256=sha256(raw).hexdigest(),
                      content_range=response.headers.get('Content-Range'),content_encoding=response.headers.get('Content-Encoding'))
            target.parent.mkdir(exist_ok=True,parents=True);target.write_bytes(raw);meta.write_text(json.dumps(info,sort_keys=True)+'\n')
        raw=target.read_bytes();record=json.loads(meta.read_text())
        require(sha256(raw).hexdigest()==record['sha256'] and record['length']==len(raw),'damaged stored HTTP response')
        if start is None:require(record['status']==200,'whole resource did not return HTTP 200')
        elif record['status']==206:
            require(re.fullmatch(rf'bytes {start}-{stop-1}/[0-9]+',record['content_range'] or '') and len(raw)==stop-start,
                    'different public byte range')
        else:require(record['status']==200 and len(raw)>=stop,'server did not supply the requested bytes')
        return raw,record


@dataclass
class Charge:
    gets:int=0
    bodies:int=0
    range_gets:int=0
    data:int=0
    hashes:int=0
    hits:int=0
    offset_advice:int=0
    fresh_values:int=0
    cached_values:int=0
    records_hashed:int=0
    local_input_bytes:int=0
    sequence:list=field(default_factory=list)


class Cache:
    def __init__(self,store):
        self.store=store;self.full={};self.runs=defaultdict(list);self.nodes={};self.offsets={}
    def fetch(self,name,c,start=None,stop=None):
        if name in self.full:
            c.hits+=1;return self.full[name] if start is None else self.full[name][start:stop]
        def remote(a,b):
            data,receipt=self.store.get(name,a,b);c.gets+=1;c.bodies+=len(data)
            if '/data/' in name:c.data+=len(data)
            else:c.hashes+=len(data)
            c.range_gets+=int(receipt['status']==206);c.sequence.append([name,a,b,receipt['status'],len(data)])
            if receipt['status']==200:self.full[name]=data;return data if a is None else data[a:b]
            return data
        if start is None:return remote(None,None)
        require(0<=start<stop,'empty HTTP byte interval');ready=self.runs[name];at=start;result=bytearray();new=[]
        for x,data in ready:
            y=x+len(data)
            if y<=at:continue
            if x>=stop:break
            if at<x:
                part=remote(at,min(stop,x));result.extend(part);new.append((at,part));at=min(stop,x)
            if at<stop and at<y:
                end=min(y,stop);result.extend(data[at-x:end-x]);at=end;c.hits+=1
        if at<stop:
            part=remote(at,stop);result.extend(part);new.append((at,part))
        if new:self.runs[name]=sorted([*ready,*new])
        require(len(result)==stop-start,'incomplete static range');return bytes(result)


def records(blob,width):
    # Native Go data tiles separate repeated tlog record texts by an additional newline.
    out=[];p=0
    for i in range(width):
        end=blob.find(b'\n\n',p)
        if end<0:
            require(i+1==width,'incomplete public record tile');end=len(blob)-1
        row=blob[p:end+1]
        require(row and row.endswith(b'\n') and b'\n\n' not in row,'invalid logged record framing')
        out.append((p,end+1,row));p=min(end+2,len(blob))
    require(p==len(blob),'unused public record data');return out


def sdk(tool,mode,signed,cells=(),directory='',domain=None):
    msg=dict(Mode=mode,Signed=b64encode(signed).decode(),Cells=cells,Directory=str(directory))
    if domain:msg.update(domain)
    p=subprocess.run([tool],input=json.dumps(msg).encode(),capture_output=True)
    require(p.returncode==0,'official Go note/tile check failed: '+p.stderr.decode(errors='replace'))
    return json.loads(p.stdout)


def shape(total,old,lo,hi):
    require(0<=lo<hi<=total and 0<old<=total,'invalid source interval')
    def visit(a,n):
        if (a+n<=lo or a>=hi) and not a<old<a+n:
            yield a,n;return
        if lo<=a and a+n<=hi:return
        half=split_size(n);yield from visit(a,half);yield from visit(a+half,n-half)
    return list(visit(0,total))


def perfect(a,n):
    for w in aligned_widths(a,a+n):
        yield a,w;a+=w


def fold(nodes):
    hashes=list(nodes);r=hashes.pop()
    while hashes:r=TreeHash.join(hashes.pop(),r)
    return r


def close(total,old,lo,rows,proof):
    hi=lo+len(rows);made={};proof=iter(proof)
    def visit(a,n):
        if (a+n<=lo or a>=hi) and not a<old<a+n:
            v=next(proof,None);require(type(v) is bytes and len(v)==32,'missing original binary sibling');short=v if a+n<=old else None
        elif n==1:
            v=TreeHash.leaf(rows[a-lo]);short=v if a<old else None
        else:
            t=split_size(n);left,l=visit(a,t);right,r=visit(a+t,n-t);v=TreeHash.join(left,right)
            short=TreeHash.join(l,r) if l is not None and r is not None else l or r
        made[a,n]=v;return v,short
    result,prior=visit(0,total);require(next(proof,None) is None and prior is not None,'extra original history material')
    return result,prior,made


def plan_slots(cells,total):
    slots={};groups=defaultdict(list)
    for a,w in cells:
        h=w.bit_length()-1;level=h//8;unit=1<<(8*level);offset=(a//unit)%B
        index=a//(unit*B);width=min(B,total//unit-index*B)
        name=tile(level,index,width);span=(offset,offset+w//unit)
        slots[a,w]=(name,*span);groups[name].append(span)
    return slots,groups


def coalesce(spans):
    out=[]
    for a,b in sorted(spans):
        if out and a<=out[-1][1]:out[-1]=(out[-1][0],max(out[-1][1],b))
        else:out.append((a,b))
    return out


def read_cells(cache,c,tool,signed,cells,total,mode,local,domain=None,object_total=None):
    values={q:cache.nodes[q] for q in cells if q in cache.nodes};new=[q for q in cells if q not in values]
    c.cached_values=len(values);c.fresh_values=len(new)
    if not new:return values
    if mode.startswith('sdk'):
        paths=sdk(tool,'plan',signed,new,domain=domain)['Objects']
        for name in paths:
            data=cache.fetch(name,c);dest=local/name;dest.parent.mkdir(exist_ok=True,parents=True)
            if not dest.is_file() or dest.read_bytes()!=data:dest.write_bytes(data)
        native=sdk(tool,'verify',signed,new,local,domain=domain)
        require(native['Saved']==len(paths) and set(native['Objects'])==set(paths),'different authenticated tile plan')
        values.update(zip(new,map(bytes.fromhex,native['Hashes']),strict=True));return values
    slots,groups=plan_slots(new,total if object_total is None else object_total)
    known={}
    for name,spans in groups.items():
        spans=coalesce(spans)
        if mode=='http-one-span':spans=[(spans[0][0],spans[-1][1])]
        for a,b in spans:
            blob=cache.fetch(name,c,32*a,32*b)
            known.update(((name,i),blob[(i-a)*32:(i-a+1)*32]) for i in range(a,b))
    for q,(name,a,b) in slots.items():
        vals=[known[name,i] for i in range(a,b)]
        while len(vals)>1:vals=[TreeHash.join(x,y) for x,y in zip(vals[::2],vals[1::2],strict=True)]
        values[q]=vals[0]
    return values


def data(cache,hints,c,total,old,lo,hi,mode):
    outs=[];first=None
    for ix in range(lo//B,(hi-1)//B+1):
        base=ix*B;a=max(lo-base,0);b=min(B,hi-base)
        width=min(B,total-base)
        if mode=='sdk-prefix':width=min(width,b)
        name=tile(-1,ix,width)
        if mode.startswith('sdk'):
            entries=records(cache.fetch(name,c),width);choices=entries
            if first is None:first=base
        else:
            if a==0 and b==width:
                choices=records(cache.fetch(name,c),width)
            else:
                hint=(name,a,b)
                if hint not in cache.offsets:
                    prior=hints[name];cache.offsets[hint]=prior[a][0],prior[b-1][1]
                    c.offset_advice+=8
                left,right=cache.offsets[hint];choices=records(cache.fetch(name,c,left,right),b-a)
            if first is None:first=base+a
        outs.extend(q[2] for q in choices)
    c.records_hashed=len(outs);c.local_input_bytes=sum(map(len,outs));return first,outs


def query(cache,hints,tool,signed,total,root,old,old_root,lo,hi,mode,local,*,domain=None,object_total=None):
    require(0<=lo<hi<=old and mode in ('sdk-full','sdk-prefix','http-ranges','http-one-span'),'invalid checked range mode')
    require(object_total is None or mode.startswith('http') and object_total>=total,'incompatible signed tile catalogue')
    c=Charge();start,rows=data(cache,hints,c,total if object_total is None else object_total,old,lo,hi,mode)
    hidden=shape(total,old,start,start+len(rows));cells=sorted({q for a,w in hidden for q in perfect(a,w)})
    vals=read_cells(cache,c,tool,signed,cells,total,mode,local,domain,object_total)
    siblings=[fold(vals[q] for q in perfect(a,w)) for a,w in hidden]
    computed,earlier,material=close(total,old,start,rows,siblings)
    require(computed==root and earlier==old_root,'static origin material fails the independently held signed/old roots')
    cache.nodes.update(vals);cache.nodes.update(material)
    return rows[lo-start:hi-start],c


def relay(cache,tool,signed,total,root,old,old_root,lo,hi,records_,local):
    hidden=shape(total,old,lo,hi);c=Charge();cells=sorted({q for a,w in hidden for q in perfect(a,w)})
    vals=read_cells(cache,c,tool,signed,cells,total,'sdk-full',local)
    proof=[fold(vals[q] for q in perfect(a,w)) for a,w in hidden]
    got,prior,_=close(total,old,lo,records_,proof);require((got,prior)==(root,old_root),'relay constructed a wrong origin range')
    return b'TGrange1'+pack('>I',len(signed))+signed+b''.join(pack('>I',len(row))+row for row in records_)+b''.join(proof),len(proof)


def read_relay(tool,old,pin,lo,hi,packet):
    r=Reader(packet);require(r.take(8)==b'TGrange1','not a native deployed range')
    verified=sdk(tool,'inspect',r.take(r.number(4)));N=verified['Size'];root=bytes.fromhex(verified['Root'])
    require(0<=lo<hi<=old<=N,'wrong requested log interval');raw=[r.take(r.number(4)) for _ in range(hi-lo)]
    hidden=shape(N,old,lo,hi);nodes=[r.take(32) for _ in hidden];r.done()
    large,small,_=close(N,old,lo,raw,nodes);require((large,small)==(root,pin),'wrong signed or original position commitment')
    return raw


def bootstrap(cache,tool,signed,n,pin,local):
    domain=dict(PriorN=n,PriorRoot=pin.hex());c=Charge()
    paths=sdk(tool,'plan-link',signed,domain=domain)['Objects'] or []
    for name in paths:
        value=cache.fetch(name,c);dest=local/name;dest.parent.mkdir(exist_ok=True,parents=True);dest.write_bytes(value)
    response=sdk(tool,'make-link',signed,directory=local,domain=domain)
    require(response['Saved']==len(paths),'unverified consistency bootstrap')
    nodes=response['PrefixProof'] or []
    domain['Proof']=nodes
    require(sdk(tool,'inspect',signed,domain=domain)['Root']==pin.hex(),'different authenticated previous head')
    packet=b'TGprior1'+pack('>I',len(signed))+signed+b''.join(bytes.fromhex(v) for v in nodes)
    return domain,packet,c


def bootstrap_read(tool,n,pin,packet):
    r=Reader(packet);require(r.take(8)==b'TGprior1','wrong historic issuer link');note=r.take(r.number(4))
    require((len(r.data)-r.at)%32==0,'truncated history bootstrap')
    proof=[r.take(32).hex() for _ in range((len(r.data)-r.at)//32)];r.done()
    verified=sdk(tool,'inspect',note,domain=dict(PriorN=n,PriorRoot=pin.hex(),Proof=proof))
    require(verified['Size']==n and verified['Root']==pin.hex(),'incorrect native old root')
    return note
