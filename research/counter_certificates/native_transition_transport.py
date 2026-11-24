"""Self-framed cold transport for original VIndex publications and the fully retained raw-only control."""

from base64 import b64decode,b64encode
from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from subprocess import PIPE,Popen,run
from tempfile import TemporaryDirectory
from time import process_time

import zstandard

from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
from native_index_transition import group,transition
from native_reorder_tape import natural,take
from packed_digit_runs import require
from rank_page_cover import Directory
from shared_window_genesis import record_tape,records
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import EMPTY
from vindex_history import leaf,fold


MAGIC=b'VIaudit1'
COLUMN=b'VIcols01'
AUX=b'VIauxm01'
KINDS=('count','gap','ef','control','shape','mix','gcount','gshape','gbase','gmix','ncount','nshape','nbase','nmix',
       'ucount','ushape','ubase','umix')
COUNT=frozenset(('count','gap','ef','control','gcount','gbase','ncount','nbase','ucount','ubase'))
MAPS=('blind','prefix','whole')
KEY='!!unregistered:numeric-window!!'
MAX_BLOCK=1<<29
COMPRESS=zstandard.ZstdCompressor(level=3)


def field(data):
    return varint(len(data))+data


def get_field(reader):
    n=natural(reader)
    require(n<=MAX_BLOCK,'native transport field exceeds receiver limit')
    return take(reader,n)


def block(data,*,plain=False):
    literal=b'\0'+field(data)
    if plain:
        return literal
    packed=b'\1'+field(COMPRESS.compress(data))
    return min((literal,packed),key=len)


def unbox(reader):
    mode=take(reader,1)[0]
    value=get_field(reader)
    if mode==0:
        return value
    require(mode==1,'unknown native transport compression')
    n=zstandard.frame_content_size(value)
    require(0<=n<=MAX_BLOCK,'unknown or oversized original frame extent')
    out=zstandard.ZstdDecompressor().decompress(value,max_output_size=MAX_BLOCK,allow_extra_data=False)
    require(len(out)==n,'bad native frame expansion')
    return out


class _Limited:
    def __init__(self,stream,size):
        self.stream=stream
        self.remaining=size

    def read(self,n):
        amount=min(n,self.remaining)
        out=take(self.stream,amount)
        self.remaining-=amount
        return out


class _Inflate:
    """Validate one physical Zstd frame while retaining only a bounded input chunk and current output."""
    def __init__(self,compressed):
        self.input=compressed
        self.first=compressed.read(18)
        self.expected=zstandard.frame_content_size(self.first)
        require(0<=self.expected<=MAX_BLOCK,'unknown or oversized complete session')
        self.decoder=zstandard.ZstdDecompressor().decompressobj()
        self.total=0
        self.buffer=b''
        self.at=0
        self.done=False

    def read(self,n):
        out=bytearray()
        while len(out)<n:
            if self.at<len(self.buffer):
                stop=min(len(self.buffer),self.at+n-len(out))
                out.extend(self.buffer[self.at:stop])
                self.at=stop
            elif self.done:
                break
            else:
                raw=self.first or self.input.read(256)
                self.first=b''
                require(raw,'truncated complete Zstd frame')
                self.buffer=self.decoder.decompress(raw)
                self.at=0
                self.total+=len(self.buffer)
                require(self.total<=self.expected,'incorrect session expansion')
                if self.decoder.eof:
                    require(not self.decoder.unused_data and self.input.remaining==0 and self.total==self.expected,
                            'extra compressed frames or incorrect session length')
                    self.done=True
        return bytes(out)


def common_body(receipt,rows,layout):
    return varint(len(rows))+field(receipt)+record_tape(rows,layout)


def encode_session(source,frames,*,resident=False,allowed=None):
    """Each frame supplies (receipt, original rows, {(family,map-mode): canonical auxiliary bytes})."""
    released=list(frames)
    header=bytes([int(resident)])+varint(len(released))+block(source)
    allow=set(KINDS if allowed is None else allowed)
    require(allow<=set(KINDS),'unknown source menu')
    framed=bytearray(header)
    whole=[bytearray(header) for _ in range(4)]
    schedule=[]
    for receipt,rows,options in released:
        raws=[common_body(receipt,rows,i) for i in range(3)]
        standalone=[block(v) for v in raws]
        best=None
        def consider(packet,layout,family,mode,aux,form):
            nonlocal best
            if best is None or len(packet)<len(best[0]):
                best=(packet,layout,family,mode,aux,form)
        if resident:
            for i,v in enumerate(standalone):
                consider(bytes([i])+v,i,None,None,None,'raw')
        else:
            # Equal auxiliary bytes can arise under several allowed strategy labels.
            # Their fixed-size labels have identical uncompressed cost here.
            aux_cache={}
            for (family,mode),aux in options.items():
                if family not in allow:
                    continue
                require(mode in MAPS and type(aux) is bytes,'wrong source transition candidate')
                if aux not in aux_cache:
                    aux_cache[aux]=block(aux),[block(field(raw)+aux) for raw in raws]
                packed,joint=aux_cache[aux]
                for i,raw in enumerate(standalone):
                    prefix=bytes([i,KINDS.index(family),MAPS.index(mode)])
                    consider(prefix+b'\0'+raw+packed,i,family,mode,aux,'split')
                    consider(prefix+b'\1'+joint[i],i,family,mode,aux,'joint')
        require(best is not None,'no eligible complete native statement')
        packet,i,family,mode,aux,form=best
        framed.extend(packet)
        schedule.append(dict(raw_layout=i,family=family,map_mode=mode,form=form,bytes=len(packet)))
        for j,tape in enumerate(whole):
            use=i if j==3 else j
            if resident:
                tape.extend(bytes([use])+block(raws[use],plain=True))
            else:
                tape.extend(bytes([use,KINDS.index(family),MAPS.index(mode),1])+block(field(raws[use])+aux,plain=True))
    # The full-session candidates hold the selected native proof operands constant.
    candidates={'per-frame':MAGIC+block(bytes(framed),plain=True)}
    for j,tape in enumerate(whole):
        candidates['whole-'+str(j)]=MAGIC+block(bytes(tape))
    key=min(candidates,key=lambda k:len(candidates[k]))
    return candidates[key],dict(schedule=schedule,transport=key,options={k:len(v) for k,v in candidates.items()},
                                bytes=len(candidates[key]),initial_fields=len(header))


@dataclass(frozen=True)
class Public:
    wasm:Path
    driver:Path
    policy:bytes
    note:Path
    scopes:Path
    operator:Path
    resident:Path
    origin:str='go'
    retain_history:bool=True


def _check_issued(config,points,pins):
    with TemporaryDirectory() as td:
        path=Path(td)/'scopes.json'
        path.write_text(json.dumps(pins))
        command=[config.scopes,config.operator,path]
        if config.origin!='go':
            command.append(config.origin)
        proc=run(command,input=json.dumps(points).encode(),capture_output=True,cwd=td)
        require(proc.returncode==0 and json.loads(proc.stdout)==[len(pins),0,0],
                'stock VIndex client rejected the output signature, scope, or state proof')


class _History:
    def __init__(self,manager,retain):
        self.manager=manager
        self.retain=retain
        self.counts={}
        self.positions=defaultdict(list)
        self.peaks=defaultdict(list)
        self.raw=[]

    def update(self,end,rows,events):
        if self.retain:
            self.raw.extend(rows)
        changes=[]
        for k,added in sorted(events.items()):
            peaks=self.peaks[k]
            count=self.counts.get(k,0)
            for p in added:
                v=leaf(p)
                carry=count
                while carry&1:
                    v=TreeHash.join(peaks.pop(),v)
                    carry>>=1
                peaks.append(v)
                count+=1
            self.counts[k]=count
            if self.retain:
                self.positions[k].extend(added)
            changes.append(dict(Key=k.decode('ascii'),New=fold(peaks).hex()))
        self.manager.stdin.write(json.dumps(dict(End=end,Changes=changes),separators=(',',':'))+'\n')
        self.manager.stdin.flush()
        result=self.manager.stdout.readline()
        require(result,'resident original Torchwood process stopped')
        root=bytes.fromhex(json.loads(result))
        require(len(root)==32,'invalid resident map root')
        return root


def read_session(packet,config,expected_cuts):
    """Verify a byte-string message; file consumers can avoid storing the whole wire using read_session_file."""
    require(type(packet) is bytes,'native session must be a byte string')
    def separate(offset):
        src=BytesIO(packet)
        src.seek(offset)
        return src
    return _read_message(BytesIO(packet),len(packet),config,expected_cuts,separate)


class _Pread:
    def __init__(self,fd,offset):
        self.fd=fd
        self.at=offset

    def tell(self):
        return self.at

    def read(self,n):
        value=os.pread(self.fd,n,self.at)
        self.at+=len(value)
        return value


def read_session_file(path,config,expected_cuts):
    """Sequential opening from the one delivered file and the independently installed public configuration."""
    path=Path(path)
    with path.open('rb') as f:
        return _read_message(f,os.fstat(f.fileno()).st_size,config,expected_cuts,lambda offset:_Pread(f.fileno(),offset))


def _body_stream(outer,after_magic):
    start=outer.tell()
    form=take(outer,1)[0]
    n=natural(outer)
    require(form in (0,1) and n==after_magic-(outer.tell()-start) and n<=MAX_BLOCK,'incorrect complete transport length')
    inner=_Limited(outer,n)
    return _Inflate(inner) if form else inner


def _read_message(outer,packet_size,config,expected_cuts,separate):
    tag=take(outer,len(MAGIC))
    auxiliary=None
    if tag==COLUMN:
        size=natural(outer)
        after_raw=outer.tell()+size
        require(len(MAGIC)<size<=MAX_BLOCK and after_raw<packet_size,'invalid signed original column length')
        other=separate(after_raw)
        aux_size=natural(other)
        require(len(AUX)<aux_size==packet_size-other.tell() and take(other,len(AUX))==AUX,'invalid native auxiliary column')
        auxiliary=_body_stream(other,aux_size-len(AUX))
        require(natural(auxiliary)==len(expected_cuts),'wrong number of native auxiliary frames')
        require(take(outer,len(MAGIC))==MAGIC,'unrecognized signed-original column')
        inner=_body_stream(outer,size-len(MAGIC))
    else:
        require(tag==MAGIC,'wrong native source transport')
        inner=_body_stream(outer,packet_size-len(MAGIC))
    profile=take(inner,1)[0]
    require(profile in (0,1) and (auxiliary is None or profile==1) and natural(inner)==len(expected_cuts) and expected_cuts,
            'unexpected number or profile of native releases')
    retained=bool(profile) and auxiliary is None
    signed,path=caps.decode(unbox(inner))
    require(sha256(config.wasm.read_bytes()).digest()==config.policy,'unapproved original mapper')
    raw=Directory(TreeHash,False)
    output=Directory(TreeHash,False)
    current=EMPTY
    points,pins=[],[]
    stats=[]
    store=None
    with ExitStack() as stack:
        project=stack.enter_context(policy(config.driver,config.wasm,config.policy))
        if retained:
            manager=stack.enter_context(Popen([config.resident,'stream'],stdin=PIPE,stdout=PIPE,text=True))
            stack.callback(manager.stdin.close)
            store=_History(manager,config.retain_history)
        for j,t in enumerate(expected_cuts):
            layout=take(inner,1)[0]
            require(layout in (0,1,2),'wrong original row layout')
            if profile:
                original=unbox(inner)
                if auxiliary is not None:
                    family,mapmode=take(auxiliary,2)
                    require(family<len(KINDS) and mapmode<len(MAPS),'unknown auxiliary source projection')
                    aux=unbox(auxiliary)
            else:
                family,mapmode,form=take(inner,3)
                require(family<len(KINDS) and mapmode<len(MAPS) and form in (0,1),'unknown source proof selector')
                if form:
                    together=BytesIO(unbox(inner))
                    original=get_field(together)
                    aux=together.read()
                else:
                    original=unbox(inner)
                    aux=unbox(inner)
            part=BytesIO(original)
            n=natural(part)
            start=raw.count
            require(type(t) is int and 0<n==t-start<=1<<20,'raw interval differs from requested releases')
            receipt=get_field(part)
            rows=records(part.read(),layout,n)
            for body in rows:
                raw.append_leaf(TreeHash.leaf(body))
            events=defaultdict(list)
            for first in range(0,n,128):
                batch=rows[first:first+128]
                labels=project(batch)
                require(len(batch)==len(labels),'approved singleton mapper skipped raw input')
                for k,positions in group(start+first,labels).items():
                    events[k].extend(positions)
            tic=process_time()
            if retained:
                current=store.update(t,rows,events)
            else:
                cut,witnesses=caps.decode(aux)
                require(not cut or cut.startswith(b'VIall001' if MAPS[mapmode]=='whole' else b'VIcut001'),
                        'wrong map transition format for the selected branch')
                if KINDS[family] in COUNT:
                    for p in witnesses:
                        if p[:4]==b'UPA1':
                            from universal_posting_append import decode as reusable
                            require(reusable(0,start,p).known_count is not None,'bounded reusable opening in count-only family')
                        else:
                            require(not p or p[:4] in (b'CNT1',b'GAP1',b'EFA1',b'GCT1',b'NCT1'),
                                    'shape witness in the counted-only family')
                current=transition(current,0,start,t,events,witnesses,cut)
            stats.append(dict(keys=len(events),occurrences=sum(map(len,events.values())),parent_index_cpu=process_time()-tic))
            sections=receipt.split(b'\n\n')
            require(len(sections)>=4,'truncated original signed output receipt')
            fields=sections[1].splitlines()
            require(len(fields)>=3 and fields[2]==f'index {j}'.encode() and fields[1].startswith(b'extra '),
                    'different native output ordinal')
            output.append_leaf(TreeHash.leaf(b64decode(fields[1][6:],validate=True)))
            cp=sections[2].splitlines()
            require(len(cp)>=3 and int(cp[1])==j+1 and b64decode(cp[2],validate=True)==output.root(),
                    'inconsistent original output checkpoint history')
            pin=dict(Size=t,Raw=raw.root().hex(),Map=current.hex())
            points.append(dict(**pin,Windows={KEY:dict(Keys=b64encode(receipt).decode(),Pages=[])}))
            pins.append(pin)
    require(not inner.read(1) and (auxiliary is None or not auxiliary.read(1)),'undeclared frames in first-reader packet')
    signed_size=authenticate_raw(config.origin,raw.count,raw.root(),[signed,[path] if config.origin=='go' else path],config.note)
    _check_issued(config,points,pins)
    return dict(profile='retained' if retained else 'stateless',cuts=pins,external_size=signed_size,
                columns=2 if auxiliary is not None else 1,
                approved_policy=config.policy.hex(),stages=stats,transport_bytes=packet_size,
                retained_keys=len(store.counts) if store else 0,retained_value_peaks=sum(map(len,store.peaks.values())) if store else 0,
                retained_native_mpt_nodes=max(0,2*len(store.counts)-1) if store else 0,
                retained_original_rows=len(store.raw) if store else 0,retained_value_positions=(
                    sum(map(len,store.positions.values())) if store else 0))
