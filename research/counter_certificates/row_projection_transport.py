"""Lay out visible data, returned complete records, and cryptographic metadata in separate columns."""

from io import BytesIO
from hashlib import sha256

from ct_semantic_index import varint
from multihead_repair_receiver import best_transport
from native_reorder_tape import natural,take
from packed_digit_runs import require
from raw_row_projection import bitmap,chunks,get_mask,mask_field
from raw_sha_opening import states
import external_prefix_caps as caps
import shared_window_genesis as genesis


def selector(indices,n):
    chosen=set(indices)
    def sparse(bits):
        buf=bytearray(varint(len(bits)));last=-1
        for p in sorted(bits):buf.extend(varint(p-last-1));last=p
        return bytes(buf)
    return min((b'\0'+sparse(chosen),b'\1'+sparse(set(range(n))-chosen)),key=len)


def members(b,n):
    r=BytesIO(b);kind=take(r,1);c=natural(r);require(c<=n and kind in (b'\0',b'\1'),'invalid output subset')
    sel=set();p=-1
    for _ in range(c):
        p+=natural(r)+1;require(p<n,'overlay outside raw input');sel.add(p)
    require(not r.read(1),'trailing overlay selector')
    return sel if kind==b'\0' else set(range(n))-sel


def layout(obj,qs):
    gap=obj[0] in (b'RGlog001',b'RGpage01')
    if gap:
        tag,signal,raw,credential,first,side,overlay,dates=obj;meta=[first,side]
    else:
        tag,signal,raw,credential,side,overlay,dates,mode=obj;meta=[side,mode]
    pins,_,_=genesis.public_request(dates,qs)
    patched=dict(overlay);headers=bytearray();hashes=bytearray();data=bytearray()
    for i,row in enumerate(raw):
        r=BytesIO(row);n=natural(r);headers.extend(varint(n))
        if gap:
            ng=natural(r);runs=[];end=0;headers.extend(varint(ng))
            for _ in range(ng):
                diff=natural(r);cnt=natural(r);a=end+diff;end=a+cnt;runs.append((a,cnt))
                headers.extend(varint(diff)+varint(cnt));after=take(r,32)
                if i not in patched:hashes.extend(after)
            mask=bitmap(n,runs)
            if not mask or not mask[0]&1:require(take(r,1)==b'\0','incorrect RFC leaf domain')
        else:
            mask=get_mask(r,n);headers.extend(mask_field(n,mask))
            if any(mask) and i not in patched and not (i==0 and 1 in pins):hashes.extend(take(r,32))
        if i in patched:
            hidden=BytesIO(patched[i]);parts=bytearray()
            for missing,a,b in chunks(n,mask):parts.extend(take(hidden if missing else r,b-a))
            require(not r.read(1) and not hidden.read(1),'wrong complete returned original')
            data.extend(parts)
        else:data.extend(r.read())
    return [b'RRcols01',tag,signal,credential,meta,dates,selector(patched,len(raw)),bytes(headers),bytes(hashes),bytes(data)]


def restore(obj,qs,*,expected_dates=None):
    if obj[0]!=b'RRcols01':return obj
    require(len(obj)==10,'bad columnar original projection')
    _,tag,signal,credential,meta,dates,encoded,headers,hashes,contents=obj
    gap=tag in (b'RGlog001',b'RGpage01')
    require(gap or tag in (b'RRlog001',b'RRpgLog1'),'unknown projected columns')
    pins,_,nrows=genesis.public_request(dates,qs)
    require(dates and (expected_dates is None or dates==expected_dates) and nrows==dates[-1] and nrows<1<<28
            and type(headers) is bytes and nrows<=len(headers)//2,'different original projection extent')
    selected=members(encoded,nrows);h=BytesIO(headers);dig=BytesIO(hashes);data=BytesIO(contents)
    result=[];overlay=[];total=0
    for i in range(nrows):
        n=natural(h);total+=n;require(n<=(4<<20)-12 and total<1<<29,'oversized original row columns')
        record=bytearray(varint(n))
        if gap:
            ng=natural(h);require(ng<=(n+1)//64,'too many original gaps');prev=0;runs=[]
            for _ in range(ng):
                a=prev+natural(h);c=natural(h);runs.append((a,c));prev=a+c
            mask=bitmap(n,runs)
        else:
            mask=get_mask(h,n);record.extend(mask_field(n,mask))
        if i in selected:
            require(any(mask),'returned overlay attached to a complete original')
            full=take(data,n);shown=bytearray();private=bytearray()
            for missing,a,b in chunks(n,mask):(private if missing else shown).extend(full[a:b])
            overlay.append([i,bytes(private)])
        else:
            vis=sum(b-a for missing,a,b in chunks(n,mask) if not missing);shown=take(data,vis)
        if gap:
            recomputed=states(full,[a+c for a,c in runs]) if i in selected else {}
            record.extend(varint(len(runs)));prev=0
            for a,c in runs:
                record.extend(varint(a-prev)+varint(c));record.extend(recomputed[a+c] if i in selected else take(dig,32));prev=a+c
            if not mask or not mask[0]&1:record.extend(b'\0')
        elif any(mask) and i not in selected and not (i==0 and 1 in pins):record.extend(take(dig,32))
        record.extend(shown);result.append(bytes(record))
    require(not h.read(1) and not dig.read(1) and not data.read(1),'trailing original projection data')
    if gap:return [tag,signal,result,credential,meta[0],meta[1],overlay,dates]
    return [tag,signal,result,credential,meta[0],overlay,dates,meta[1]]


def best(obj,qs,*,memo=None):
    key=(sha256(caps.encode(obj)).digest(),any(q[1]==1 for q in qs)) if memo is not None else None
    if memo is not None and key in memo:return memo[key]
    conventional,old=best_transport(obj)
    alternate=layout(obj,qs)
    require(restore(alternate,qs)==obj,'columnar form changed original projection')
    column,kind=best_transport(alternate)
    result=(column,'columns/'+kind) if len(column)<len(conventional) else (conventional,'ordinary/'+old)
    if memo is not None:memo[key]=result
    return result
