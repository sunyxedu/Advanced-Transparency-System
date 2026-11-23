"""Open source-certified frame margins under a fixed public CARRY child image and original log signature."""

from hashlib import sha256
from pathlib import Path
from struct import pack,unpack
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
from shared_manifest_source import stored_frame
from checkpoint_buffer import compact_ref

AREA=Path('tmp/cross-key-margin-2026-11-23')
IMAGE='0ce10472190fe9e6b7a97cfe9b450598f587b356417832a3e82a8b8d36cb5b2c'


def field_hash(source):
    return sha256(source).digest()


def fields(rows,fan):
    bound=bytearray(b'MFbounds'+pack('>I',len(rows)))
    count=bytearray(b'MFtotals'+pack('>I',len(rows)))
    seen=set()
    for k,first,last,r in rows:
        require(type(k) is bytes and len(k)==32 and k not in seen and 0<=first<=last and 1<=r<=last-first+1,
                'invalid original row fields')
        seen.add(k);bound.extend(k+pack('>QQQ',first,last,r));count.extend(k+pack('>Q',r))
    require(all(type(x) is int and 0<=x<=len(rows) for x in fan),'bad raw fanout')
    degrees=b'MFfan001'+pack('>I',len(fan))+b''.join(pack('>I',x) for x in fan)
    return field_hash(bound),field_hash(count),field_hash(degrees)


def leaf(epoch,base,n,raw,commits):
    require(0<epoch<1<<32 and 0<=base<1<<64 and 0<n<=1<<20 and all(len(v)==32 for v in (raw,*commits)),
            'bad source margin frame')
    return TreeHash.leaf(b'MFframe1'+pack('>IQI',epoch,base,n)+raw+b''.join(commits))


def authorise(trust,host,receipt,signed,notes):
    claim=verified_journal(host,IMAGE,receipt)
    require(len(claim)==188 and claim[:40]==b'MFclaim1'+trust.raw_image and
            claim[40:80]==b'CPCARRY1'+trust.policy,'wrong installed source or mapper')
    size,epochs=unpack('>QI',claim[80:92]);root=claim[124:156];catalogue=claim[156:]
    require(0<epochs<=size and epochs<trust.rules().stride,'wrong source extent')
    signed_link(trust.origin,signed,SimpleNamespace(size=size,raw=root),notes)
    return claim[40:124],root,epochs,catalogue


def check_frame(approved,epoch,base,rows,fan,raw,path):
    _,_,epochs,catalogue=approved
    for _,first,last,_ in rows:require(base<=first<=last<base+len(fan),'wrong source interval')
    verify_inclusion(epochs,epoch-1,leaf(epoch,base,len(fan),raw,fields(rows,fan)),catalogue,tuple(path))


def prepare(original,epochs,parent_journal):
    views=original.views['ordinary'][:epochs+1];n=views[-1].size
    require(parent_journal.startswith(b'CPCARRY1'+original.trust.policy+pack('>QI',n,epochs)),'different genuine parent')
    witness=bytearray(b'MFinput1'+original.trust.raw_image+parent_journal)
    table=Directory(TreeHash,True);records=[];expansions=0
    def optional(node):
        nonlocal expansions
        ref=node.ref
        if ref.count<=2 or ref.count==ref.last-ref.first+1:return
        left,right=node.children
        witness.extend(compact_ref(left.ref)+compact_ref(right.ref));expansions+=1
        optional(left);optional(right)
    for epoch,(old,new) in enumerate(zip(views,views[1:]),1):
        base,end=old.size,new.size
        header,groups=stored_frame(original,epoch-1,base,end,rows=True)
        witness.extend(pack('>II',end-base,len(groups))+b''.join(header.tiles));rows=[]
        for k,node in groups:
            key=k.to_bytes(32,'big');r=node.ref;rows.append((key,r.first,r.last,r.count))
            witness.extend(key+compact_ref(r));optional(node)
        fan=[len(set(v)) for v in original.labels[base:end]]
        table.append_leaf(leaf(epoch,base,end-base,new.raw,fields(rows,fan)))
        records.append((base,rows,fan,new.raw))
    expected=b'MFclaim1'+original.trust.raw_image+parent_journal+views[-1].raw+table.root()
    return bytes(witness),expected,[(b,rows,fan,h,inclusion_path(table.at(epochs),e))
                                   for e,(b,rows,fan,h) in enumerate(records)],expansions
