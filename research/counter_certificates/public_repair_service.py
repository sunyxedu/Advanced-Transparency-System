"""One untrusted public correction sheet for readers with different raw/semantic side information."""

from array import array
from sys import byteorder
import zstandard

import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import licensed_record_projection as licensed
from packed_digit_runs import require
import selective_genesis_raw as raw_cut
from rfc_source_batch import aligned_widths
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release
from universal_row_repair import P,decoded_bytes,decoded_raw,encode_names,decode_names
from repair_payload_partition import restore_bands


def wire(obj):
    data=caps.encode(obj);comp=b'RZ1'+zstandard.ZstdCompressor(level=12).compress(data)
    return min(b'RC1'+data,comp,key=len)


def unwire(v):
    require(v[:3] in (b'RZ1',b'RC1'),'unknown public packet')
    data=zstandard.ZstdDecompressor().decompress(v[3:],max_output_size=1<<30,allow_extra_data=False) if v[:3]==b'RZ1' else v[3:]
    return caps.decode(data)


def field_bytes(vals):
    a=array('Q',vals)
    if byteorder!='little':a.byteswap()
    return a.tobytes()


def field_words(data):
    require(type(data) is bytes and len(data)%8==0,'invalid repair-field framing')
    a=array('Q');a.frombytes(data)
    if byteorder!='little':a.byteswap()
    require(all(x<P for x in a),'noncanonical repair field')
    return a


def sheet_wire(n,sheet):
    grouped='bands' in sheet
    body=[[a,b,field_bytes(v)] for a,b,v in sheet['bands']] if grouped else field_bytes(sheet['payload'])
    tag=b'HRbands1' if grouped else b'HQsheet1' if sheet.get('code')=='qpascal' else b'HRsheet1'
    return caps.encode([tag,n,[field_bytes(v) for v in sheet['tags']],body,
                        [field_bytes(v) for v in sheet.get('raw',())]])


def open_sheet(wire,n):
    v=caps.decode(wire)
    require(type(v) is list and len(v)==5 and v[0] in (b'HRsheet1',b'HQsheet1',b'HRbands1') and type(v[1]) is int and v[1]==n and
            type(v[2]) is list and len(v[2])<=5 and type(v[4]) is list and len(v[4]) in (0,4,5),'wrong original repair sheet')
    out=dict(tags=[field_words(x) for x in v[2]],raw=[field_words(x) for x in v[4]])
    if v[0]!=b'HRbands1':
        out['payload']=field_words(v[3])
        if v[0]==b'HQsheet1':out['code']='qpascal'
    else:
        require(type(v[3]) is list and all(type(row) is list and len(row)==3 for row in v[3]),'invalid original band list')
        out['bands']=[(a,b,field_words(x)) for a,b,x in v[3]]
    return out


def restored(rows,holes,budget,sheet):
    if 'bands' in sheet:return restore_bands(rows,holes,budget,sheet['tags'],sheet['bands'])
    return decoded_bytes(rows,holes,budget,sheet['tags'],sheet['payload'],qpascal=sheet.get('code')=='qpascal')


def source_projection(kind,trust,source_type,journal,signal,calendar,requests,bodies,guesses,holes,budget,wire,go,*,raw_pin=True,raw_errors=0):
    licensed.licensed_dates(kind,trust,source_type,journal,calendar)
    n=calendar[-1];pins,held,_=genesis.public_request(calendar,requests)
    require(len(guesses)==n and all(type(i) is int and 0<=i<n and type(b) is bytes for i,b in bodies.items()),'invalid partial original input')
    sheet=open_sheet(wire,n)
    data,work=restored([encode_names(v) for v in guesses],holes,budget,sheet)
    labels=[decode_names(v) for v in data]
    known=[TreeHash.leaf(bodies[i]) if i in bodies else None for i in range(n)]
    if raw_pin and 1 in pins and known[0] is None:known[0]=pins[1]
    erased=sum(v is None for v in known)
    leaves=decoded_raw(known,sheet['raw'],raw_errors,qpascal=sheet.get('code')=='qpascal') if erased or raw_errors else known
    if raw_errors:
        bodies={i:v for i,v in bodies.items() if known[i]==leaves[i]}
    answers,checked=authorize_recovered(kind,trust,source_type,journal,signal,calendar,requests,bodies,labels,leaves,go)
    return answers,dict(**work,raw_erasures=erased,**checked)


def authorize_recovered(kind,trust,source_type,journal,signal,calendar,requests,bodies,labels,leaves,go):
    """The original scope binds the projection; reconciliation never supplies independent authorization."""
    licensed.licensed_dates(kind,trust,source_type,journal,calendar)
    n=calendar[-1];pins,held,_=genesis.public_request(calendar,requests)
    require(len(labels)==len(leaves)==n and all(type(p) is int and 0<=p<n and type(v) is bytes and
            TreeHash.leaf(v)==leaves[p] for p,v in bodies.items()),'retained body disagrees with recovered original leaf')
    cut=raw_cut.read(n,calendar,pins,dict(enumerate(leaves)),b'')
    signed_size,_,_=signed.read(trust.origin,cut,signal,go)
    frames=[];expanded={};a=0
    for j,b in enumerate(calendar,1):
        rows,found=licensed.full_rows(labels,a,b,leaves)
        expanded.update(((j,k),ps) for k,ps in found.items())
        at=a;tiles=[]
        for w in aligned_widths(a,b):tiles.append(cut.subroot(at,w));at+=w
        frames.append(manifest.Manifest(trust.policy,a,b-a,tuple(tiles),rows))
        a=b
    return licensed.finish(kind,trust,source_type,journal,cut,held,requests,frames,expanded,bodies,signed_size)


def original_replay(kind,trust,signal,calendar,requests,guesses,holes,budget,wire,reader,wasm,go):
    n=calendar[-1];sheet=open_sheet(wire,n)
    require(not sheet['raw'] and len(guesses)==n,'wrong raw-replay lane')
    rows,cost=restored(guesses,holes,budget,sheet)
    answers,work=genesis.read_rows(trust,kind,calendar,requests,signal,rows,reader,wasm,go,
                                   through_terminal=True,transport_batch=256)
    return answers,dict(**cost,**work)
