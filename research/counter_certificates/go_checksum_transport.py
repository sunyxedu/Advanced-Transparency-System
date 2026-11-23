"""Reversibly encode complete checksum records and already public masked fragments with the same grammar."""

from base64 import b64decode,b64encode
from datetime import datetime,timezone
from io import BytesIO
import re
from struct import pack,unpack_from

import zstandard

from byte_row_projection import decode_plan,pieces
from ct_semantic_index import varint
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from native_reorder_tape import natural,take
from packed_digit_runs import require
from row_projection_transport import members
import shared_window_genesis as genesis


FULL=b'GSfull01';MIXED=b'GSbyte01'
LINE=re.compile(rb'([^ \n]+) ([^ \n]+) h1:([A-Za-z0-9+/]{43}=)\n\1 \2/go\.mod h1:([A-Za-z0-9+/]{43}=)\n')
PSEUDO=re.compile(rb'(.+)-([0-9]{14})-([0-9a-f]{12})(\+incompatible)?')
ZERO=bytes(46)+b'='


def full_row(row):
    match=LINE.fullmatch(row)
    if not match:return None
    p,v,h1,h2=match.groups();a,b=b64decode(h1,validate=True),b64decode(h2,validate=True)
    if b64encode(a)!=h1 or b64encode(b)!=h2:return None
    return p,v,a,b


def saved_row(p,v,a,b):
    root=p+b' '+v
    return root+b' h1:'+b64encode(a)+b'\n'+root+b'/go.mod h1:'+b64encode(b)+b'\n'


def masked_parts(n,plan,shown):
    source=BytesIO(shown);material=bytearray(n)
    for a,b,exc in pieces(n,plan):
        if exc is None:material[a:b]=take(source,b-a)
    require(not source.read(1),'wrong visible native bytes')
    lines=bytes(material).split(b'\n')
    if len(lines)!=3 or lines[-1] or not lines[0].endswith(b' '+ZERO):return None
    prefix=lines[0][:-1-len(ZERO)]
    if lines[1]!=prefix+b'/go.mod '+ZERO or prefix.count(b' ')!=1:return None
    p,v=prefix.split(b' ')
    return (p,v) if p and v else None


def terms(obj):
    if obj[0]==b'RGfull01':
        _,sig,dates,k,raw=obj;n=dates[-1];records=genesis.records(raw,k,n)
        return [FULL,sig,dates,k],[(len(v),(),v,True) for v in records]
    require(obj[0] in (b'BYlog001',b'BYres001') and len(obj)==9,'unknown original byte source')
    _,sig,cert,side,dates,selector,header,hashes,data=obj
    n=dates[-1];selected=members(selector,n);r=BytesIO(header);d=BytesIO(data);rows=[]
    for i in range(n):
        size=natural(r);plan=decode_plan(size,take(r,natural(r)));complete=not plan or i in selected
        span=size if complete else size-sum(b-a for a,b,_ in plan)
        rows.append((size,plan,take(d,span),complete))
    require(not r.read(1) and not d.read(1),'unused native source bytes')
    return [MIXED,*obj[:8]],rows


def intern(values,distance):
    ids={};seen={};unique=[];flags=bytearray((len(values)+7)//8);refs=bytearray()
    for i,value in enumerate(values):
        if value not in ids:
            flags[i//8]|=1<<(i%8);ids[value]=len(unique);unique.append(value)
        else:refs.extend(varint(i-seen[value]-1 if distance else ids[value]))
        seen[value]=i
    return bytes(flags),bytes(refs),unique


def expand(flags,refs,unique,count,distance):
    require(len(flags)==(count+7)//8 and (not count%8 or flags[-1]>>(count%8)==0),'incorrect discovery bitmap')
    r=BytesIO(refs);source=iter(unique);order=[];out=[]
    for i in range(count):
        if flags[i//8]&(1<<(i%8)):
            value=next(source,None);require(value is not None,'missing source dictionary value');order.append(value)
        else:
            ref=natural(r)
            require(ref<(len(out) if distance else len(order)),'reference to unknown source dictionary value')
            value=out[i-1-ref] if distance else order[ref]
        out.append(value)
    require(next(source,None) is None and not r.read(1),'unused source dictionary data');return out


def text_field(values,mode):
    if mode==0:return [0,b'\n'.join(values)]
    if mode==1:return [1,values]
    flags,refs,unique=intern(values,mode==3);return [mode,flags,refs,b'\n'.join(unique)]


def text_back(field,count):
    mode=field[0]
    if mode==4:return version_back(field,count)
    if mode<=1:
        require(count or not field[1],'nonempty dictionary for zero raw strings')
        data=field[1].split(b'\n') if mode==0 and count else field[1] if mode==1 else []
        require(len(data)==count,'incorrect text column cardinality');return data
    require(mode in (2,3),'unknown text dictionary');flags,refs,bank=field[1:]
    return expand(flags,refs,bank.split(b'\n') if bank else [],count,mode==3)


def version_field(values,outer):
    if outer:
        flags,refs,source=intern(values,outer==2)
    else:
        flags=refs=b'';source=values
    kinds=bytearray((len(source)+7)//8);ordinary=[];prefix=[];times=bytearray();ids=bytearray();suffix=bytearray()
    for i,text in enumerate(source):
        m=PSEUDO.fullmatch(text)
        if m:
            stamp=m[2].decode()
            try:t=int(datetime(int(stamp[:4]),int(stamp[4:6]),int(stamp[6:8]),int(stamp[8:10]),int(stamp[10:12]),int(stamp[12:]),tzinfo=timezone.utc).timestamp())
            except (OverflowError,ValueError):t=-1
            if 0<=t<1<<32:
                kinds[i//8]|=1<<(i%8);j=len(prefix);prefix.append(m[1]);times.extend(pack('>I',t));ids.extend(bytes.fromhex(m[3].decode()))
                if j%8==0:suffix.append(0)
                if m[4]:suffix[j//8]|=1<<(j%8)
                continue
        ordinary.append(text)
    return [4,outer,flags,refs,len(source),bytes(kinds),text_field(ordinary,0),text_field(prefix,0),bytes(times),bytes(ids),bytes(suffix)]


def version_back(field,count):
    _,outer,flags,refs,size,kinds,regular,pre,times,hashes,suffix=field
    require(outer in (0,1,2) and type(size)is int and 0<=size<=count and len(kinds)==(size+7)//8 and
            (not size%8 or kinds[-1]>>(size%8)==0),'invalid original pseudo-version mask')
    ps=sum(v.bit_count() for v in kinds);other=iter(text_back(regular,size-ps));prefix=iter(text_back(pre,ps));values=[];j=0
    require(len(times)==4*ps and len(hashes)==6*ps and len(suffix)==(ps+7)//8,'incomplete pseudo-version fields')
    for i in range(size):
        if kinds[i//8] & (1<<(i%8)):
            # This uses a timezone-independent UTC representation of the actual original ASCII timestamp.
            t=datetime.fromtimestamp(unpack_from('>I',times,4*j)[0],timezone.utc).strftime('%Y%m%d%H%M%S').encode()
            h=hashes[6*j:6*j+6].hex().encode();tail=b'+incompatible' if suffix[j//8]&(1<<(j%8)) else b''
            values.append(next(prefix)+b'-'+t+b'-'+h+tail);j+=1
        else:values.append(next(other))
    if outer:return expand(flags,refs,values,count,outer==2)
    require(size==count and not flags and not refs,'unexpected outer version references');return values


def binaries(values,mode):
    if mode==0:return [0,b''.join(values)]
    flags,refs,unique=intern(values,mode==2);return [mode,flags,refs,b''.join(unique)]


def binary_back(field,count):
    require(field[0] in (0,1,2),'unknown original checksum column');bank=field[-1]
    require(len(bank)%32==0,'truncated original checksum')
    values=[bank[i:i+32] for i in range(0,len(bank),32)]
    if field[0]==0:
        require(len(values)==count,'missing original checksum');return values
    return expand(field[1],field[2],values,count,field[0]==2)


def candidates(original):
    context,rows=terms(original);parsed=[];unshaped=False
    for n,s,v,complete in rows:
        atom=full_row(v) if complete else masked_parts(n,s,v)
        if complete and atom is None:return
        if not complete and atom is None:unshaped=True
        parsed.append(atom)
    full=[v for v,row in zip(parsed,rows) if row[3]]
    checks=[v[i] for v in full for i in (2,3)]
    checksum_options=[(0,binaries(checks,mode)) for mode in range(3)]
    checksum_options.extend((1,[binaries(checks[::2],a),binaries(checks[1::2],b)]) for a,b in ((0,1),(0,2),(1,1),(1,2),(2,2)))
    # Keep the better candidates under an actual whole-column fast compressor, then evaluate complete messages.
    compress=zstandard.ZstdCompressor(level=7).compress
    checksum_options=sorted(checksum_options,key=lambda x:len(compress(caps.encode(x))))[:3]
    forms=[False,True] if context[0]==MIXED and not unshaped else [False]
    for modeled in forms:
        items=parsed if modeled else full
        opaque=b'' if modeled else b''.join(row[2] for row in rows if not row[3])
        fields=[]
        for j in (0,1):
            vals=[v[j] for v in items];options=[text_field(vals,mode) for mode in range(4)]
            best=sorted(options,key=lambda x:len(compress(caps.encode(x))))[:2]
            if j==1:
                versions=[version_field(vals,mode) for mode in range(3)]
                best.extend(sorted(versions,key=lambda x:len(compress(caps.encode(x))))[:2])
            fields.append(best)
        for p in fields[0]:
            for v in fields[1]:
                for mode,token in checksum_options:
                    yield [*context,int(modeled),p,v,mode,token,opaque]


def restore(obj,*,raw_rows=False,expected_dates=None):
    if obj[0] not in (FULL,MIXED):return obj
    modeled,paths,versions,bmode,values,opaque=obj[-6:];require(modeled in (0,1) and bmode in (0,1),'invalid checksum encoding')
    if obj[0]==FULL:
        _,signal,dates,k=obj[:-6]
    else:
        _,tag,signal,cert,side,dates,sel,headers,hashes=obj[:-6]
    require(type(dates)is list and dates and all(type(v)is int and 0<=v<1<<28 for v in dates) and
            dates==sorted(set(dates)) and (expected_dates is None or dates==expected_dates),'different or unbounded original calendar')
    n=dates[-1]
    if obj[0]==FULL:
        descs=[(None,(),True)]*n
    else:
        require(type(headers)is bytes and n<=len(headers)//2,'small source header cannot describe claimed extent');selected=members(sel,n)
        h=BytesIO(headers);descs=[]
        for i in range(n):
            length=natural(h);plan=decode_plan(length,take(h,natural(h)));descs.append((length,plan,not plan or i in selected))
        require(not h.read(1),'remaining source fields')
    count=sum(yes for _,_,yes in descs);pc=n if modeled else count
    pp=iter(text_back(paths,pc));vv=iter(text_back(versions,pc))
    if bmode==0:dig=iter(binary_back(values,2*count))
    else:dig=iter(x for pair in zip(binary_back(values[0],count),binary_back(values[1],count),strict=True) for x in pair)
    raw=[];tail=BytesIO(opaque)
    for size,plan,complete in descs:
        if complete:
            result=saved_row(next(pp),next(vv),next(dig),next(dig))
            require(size is None or len(result)==size,'wrong recovered full original length')
        elif modeled:
            prefix=next(pp)+b' '+next(vv);shadow=prefix+b' '+ZERO+b'\n'+prefix+b'/go.mod '+ZERO+b'\n'
            require(len(shadow)==size,'wrong recovered projected length')
            result=b''.join(shadow[a:b] for a,b,exc in pieces(size,plan) if exc is None)
        else:result=take(tail,size-sum(b-a for a,b,_ in plan))
        raw.append(result)
    require(not tail.read(1),'unused partial source fragment')
    if obj[0]==FULL:
        return [b'RGrows01',signal,dates,raw] if raw_rows else [b'RGfull01',signal,dates,k,genesis.record_tape(raw,k)]
    return [tag,signal,cert,side,dates,sel,headers,hashes,b''.join(raw)]


def strongest(obj,*,shortlist=3):
    quick=zstandard.ZstdCompressor(level=7).compress
    ranked=sorted(((len(quick(caps.encode(v))),i,v) for i,v in enumerate(candidates(obj))),key=lambda z:z[:2])
    retained={i for _,i,_ in ranked[:shortlist]};families=set()
    for _,i,v in ranked:
        key=v[-6],v[-4][0]==4
        if key not in families:retained.add(i);families.add(key)
    options=[]
    for _,i,value in ranked:
        if i not in retained:continue
        require(restore(value)==obj,'lossless checksum layout changed authentic source bytes')
        data,codec=best_transport(value);require(restore(transport(data))==obj,'incorrect compressed checksum fields')
        options.append((len(data),data,'checksum/'+codec))
    return min(options,key=lambda v:v[0])[1:] if options else best_transport(obj)
