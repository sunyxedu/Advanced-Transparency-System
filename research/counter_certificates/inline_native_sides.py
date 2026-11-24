"""Literal or client-decoded side operands co-located with historic native search rows."""

from collections import defaultdict
from pathlib import Path
from struct import Struct

from coded_native_archive import xor
from ct_semantic_index import varint
from historical_native_layout import page_ranges
from native_version_pages import HEADER,LINKS,NOTHING,Reader,_locator
from packed_digit_runs import require
from vindex_external_audit import EMPTY,U64,VALUE,bit,mpt_leaf,valid_name


PIN=Struct('>Q32s')
KINDS={'pair':(b'VIfpair1',50,18),'both':(b'VIfboth1',82,18),
       'proper':(b'VIfprop2',50,18),'all':(b'VIfall02',50,50),'lean_pair':(b'VIpfree1',50,18)}


def make(history,owner,capacity,path,kind):
    magic,branch,leaf=KINDS[kind]
    rows,sites=history.rows,history.sites
    groups=defaultdict(lambda:defaultdict(list))
    width=[0]*len(rows)
    children={child for row in rows[1:] if row[2] for child in row[3:5]}
    root_only=set(history.roots)-children-{0}
    for i in range(1,len(rows)):
        e,_,code,a,b,_=rows[i]
        groups[owner[sites[i]]][e].append(i)
        width[i]=branch if code else leaf
        if kind=='lean_pair' and code and not rows[a][2] and not rows[b][2]:
            width[i]=LINKS.size
        if kind in ('proper','all') and i in root_only:
            width[i]=LINKS.size
    bits=(capacity-1).bit_length()
    homes=[NOTHING]*len(rows)
    current=0
    pages=[]
    for c,timeline in sorted(groups.items()):
        stages=[timeline[e] for e in sorted(timeline)]
        live={}
        born=[]
        retired=[]
        for change in stages:
            retired.append(sum(width[live.get(sites[i],0)] for i in change))
            born.append(sum(width[i] for i in change))
            live.update((sites[i],i) for i in change)
        windows,price=page_ranges(born,retired,capacity,entry=0)
        initial=current
        live.clear()
        for a,z in windows:
            live.update((sites[i],i) for i in stages[a])
            items=list(live.values())
            for j in range(a+1,z):
                live.update((sites[i],i) for i in stages[j])
                items.extend(stages[j])
            size=sum(width[i] for i in items)
            offset=0
            for i in items:
                if homes[i]==NOTHING:
                    homes[i]=_locator(current,size,offset,bits)
                offset+=width[i]
            pages.append((c,current,size,items))
            current+=size
        require(price==current-initial,'priced verification rows differ from physical page payload')
    path=Path(path)
    path.mkdir(exist_ok=True,parents=True)
    with (path/'pages').open('wb') as out:
        for c,start,size,items in pages:
            pos=0
            local={}
            for i in items:
                local[i]=_locator(start,size,pos,bits)
                pos+=width[i]
            for i in items:
                _,_,code,a,b,h=rows[i]
                if code:
                    left,right=rows[a][-1],rows[b][-1]
                    if kind=='lean_pair':
                        lp,rp=bool(rows[a][2]),bool(rows[b][2])
                        code|=(int(lp)<<14)|(int(rp)<<15)
                        value=xor(left,right) if lp and rp else left if lp else right if rp else b''
                    else:
                        value=xor(left,right) if kind=='pair' else (left+right if kind=='both' else h)
                    a=local[a] if owner[sites[a]]==c else homes[a]
                    b=local[b] if owner[sites[b]]==c else homes[b]
                else:
                    value=h if kind=='all' else b''
                if kind in ('proper','all') and i in root_only:
                    code|=0x8000
                    value=b''
                out.write(LINKS.pack(code,a,b)+value)
            require(out.tell()==start+size,'different packed native verification extent')
    with (path/'roots').open('wb') as out:
        out.write(HEADER.pack(magic,capacity,len(history.roots)))
        for root in history.roots:
            out.write(PIN.pack(homes[root],rows[root][-1] if root else EMPTY))
    return dict(bytes=current,root_index=(path/'roots').stat().st_size,pages=len(pages),compulsory=sum(width),
                public_root_only_rows=len(root_only))


class ProofRows(Reader):
    def __init__(self,path,original_fields,kind,*,physical_block=4096):
        self.kind=kind
        self.magic,self.bsize,self.lsize=KINDS[kind]
        super().__init__(path,original_fields,physical_block=physical_block)
        self.placed_hashes=True  # A leaf with no private digest still has a complete navigation header.

    def batch_wire(self,epoch,names):
        require(0<=epoch<self.epochs and names and all(map(valid_name,names)),'invalid original names or cutoff')
        root,expected=PIN.unpack(self._take('roots',HEADER.size+epoch*PIN.size,PIN.size))
        if root==NOTHING:
            require(expected==EMPTY,'different empty original root')
            return expected,b'VISP1\0\0\0'
        cache={}
        blocks={}
        labels={}
        fields={}
        def get(ptr):
            if ptr not in fields:
                page,off=self._locate(ptr,cache,blocks)
                raw,left,right=LINKS.unpack_from(page,off)
                if self.kind=='lean_pair':
                    code=raw&0x3fff
                    stop=off+(self.bsize if raw>>14 else LINKS.size)
                else:
                    code=raw&0x7fff
                    stop=off+(LINKS.size if raw&0x8000 else self.bsize if code else self.lsize)
                require(stop<=len(page),'short native parent record')
                fields[ptr]=code,left,right,page[off+LINKS.size:stop],raw>>14
            return fields[ptr]
        def terminal(ptr):
            if ptr not in labels:
                _,a,b,_,_=get(ptr)
                size=int.from_bytes(self._take('keys',a,2),'big')
                k=self._take('keys',a+2,size)
                labels[ptr]=k,VALUE.unpack(self._take('values',b,VALUE.size))[-1]
            return labels[ptr]
        opened=set()
        for k in names:
            v=root
            last=-1
            while True:
                opened.add(v)
                tag,a,b,_,_=get(v)
                if not tag:
                    break
                split=tag-1
                require(last<split<8192,'noncanonical native path')
                last=split
                v=b if bit(k,split) else a
        program=bytearray()
        payload=bytearray()
        todo=[(root,b'',False)]
        while todo:
            v,side,primitive=todo.pop()
            if v not in opened:
                program.append(0)
                if self.kind in ('proper','all'):
                    tag,_,_,stored,_=get(v)
                    require(stored or not tag,'missing historic internal sibling')
                    side=stored if stored else mpt_leaf(*terminal(v))
                elif self.kind=='lean_pair' and primitive:
                    side=xor(side,mpt_leaf(*terminal(v)))
                    self.stats['primitive_side_hashes']+=1
                require(len(side)==32,'incomplete old native side word')
                payload.extend(side)
                continue
            tag,a,b,stored,flags=get(v)
            if tag:
                program.extend(varint(tag+1))
                if self.kind=='both':
                    left,right=stored[:32],stored[32:]
                elif self.kind=='pair':
                    left=right=stored
                elif self.kind=='lean_pair':
                    left=right=stored or bytes(32)
                else:
                    left=right=b''
                todo.extend(((b,right,not flags&2),(a,left,not flags&1)))
            else:
                k,value=terminal(v)
                program.extend(b'\1'+varint(len(k))+k+value)
        self.stats.update(logical_pages=len(cache),aligned_page_blocks=len(blocks),row_reads=len(fields),side_words=len(payload)//32)
        mode=({'pair':5,'lean_pair':6}.get(self.kind,0) if payload else 0)
        return expected,bytes(b'VISP1'+bytes([mode])+varint(len(program))+program+b'\0'+payload)
