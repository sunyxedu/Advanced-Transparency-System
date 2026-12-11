"""Open one certified boundary among original posting groups and verify the returned raw records inside them."""

from bisect import bisect_left

from checkpoint_buffer import compact_ref
import checkpoint_manifest as manifest
import compact_history_read as history
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_postings as hist
import ordered_positions
from packed_digit_runs import require
import registered_rows as rows
import registered_window as bound
import source_group_units as source_units
from vindex_history import uint


class Archive(rows.Archive):
    def __init__(self,p,tree,raw,*,joint_births=False):
        super().__init__(p,tree,raw,grouped=True,joint_births=joint_births)
        self.group_nodes, self.last_positions = {}, {}

    def append(self,frame,labels):
        previous=self.states[-1]
        data=self.raw[previous.cut.size:previous.cut.size+len(labels)]
        summary,nodes=manifest.make(self.p.policy,previous.cut.size,data,labels,tree_catalogue=frame.journal[:8]==b'CPSRC002')
        return self.ingest(frame,summary,nodes)

    def ingest(self,frame,summary,nodes):
        """Reuse a verified source's original posting trees without hashing their individual occurrences again."""
        previous=self.states[-1]
        require(tuple((key,node.ref) for key,node in nodes)==summary.rows,'different original posting handles')
        peaks=manifest.starting_peaks(self.tree,previous.cut.size)
        stamp,units=source_units.advance(self.p,previous.cut,previous.index+1,frame,summary,peaks)
        require(self.tree.at(stamp.size).root==stamp.raw,'different original grouped Merkle prefix')
        state=self.apply_units(frame,(peaks,summary),stamp,units)
        for key,node in nodes:
            self.group_nodes[key,node.ref.first]=node
            self.last_positions.setdefault(key,[]).append(node.ref.last)
        return state


def _inner(node,raw,lo,hi,latest):
    ref=node.ref
    tape=hist.prove([node],lo,hi,latest)
    original=hist.read((ref,),lo,hi,latest,tape)
    positions=[pos for pos,_ in original]
    payload=[raw[pos] for pos in positions]
    if ref.count==len(positions):
        return [0,ordered_positions.encode(lo,hi,positions),payload]
    claimed=positions[0] if latest and positions else None
    lower=lo if claimed is None else claimed
    tape=hist.prove([node],lower,hi,False)
    version,proof=history.packet([ref],lower,hi,tape,payload)
    return [version,compact_ref(ref),claimed,proof,payload]


def _recover(item,lo,hi,latest):
    require(type(item) is list and item and type(item[0]) is int,'incorrect nested posting group')
    if item[0]==0:
        require(len(item)==3 and type(item[2]) is list and 0<len(item[2])<=hi-lo
                and (not latest or len(item[2])==1),'incomplete whole original group')
        positions=ordered_positions.decode(lo,hi,len(item[2]),item[1])
        terms=[]
        for i,(pos,data) in enumerate(zip(positions,item[2],strict=True)):
            require(type(data) is bytes,'incorrect original group payload')
            hist.carry(i,terms,hist.atom(pos,TreeHash.leaf(data)),hist.join)
        return hist.fold(terms,hist.join),tuple(zip(positions,item[2],strict=True))
    require(item[0] in (1,2) and len(item)==5,'unknown partial original group')
    version,encoded,claimed,proof,payload=item
    ref=history.exact_ref(encoded)
    require(claimed is None or latest and uint(claimed) and lo<=claimed<hi,'incorrect latest group position')
    lower=lo if claimed is None else claimed
    answer=history.read([ref],lower,hi,proof,payload,4*ref.count.bit_length()+32,version)
    if latest:
        require(not answer if claimed is None else len(answer)==1 and answer[0][0]==claimed,'incorrect latest group result')
    return ref,answer


def _previous(body, number, latest):
    if latest:
        return None
    mode=body[1]%4
    rank=body[3]
    if mode==bound.TERMINAL_LAST and number==0:
        return body[5]
    if mode in (bound.SUCCESSOR,bound.TERMINAL_RANGE) and rank-int(mode==bound.SUCCESSOR)>number:
        return body[6]
    return None


def query(a,index,size,name,lo,hi,latest,*,basic=False):
    return _query(a,index,size,name,lo,hi,latest,bound.query,basic=basic)


def _query(a,index,size,name,lo,hi,latest,unit_query,*,basic=False):
    key=route(name)
    low=0 if latest else lo
    if not latest and key in a.first:
        j=bisect_left(a.last_positions[key],lo)
        first=a.positions[key]
        if j<len(first):
            low=min(low,first[j])
    def payload(k,pos):
        return a.group_nodes[k,pos].ref.encode()
    virtual=unit_query(a,index,size,name,low,hi,latest,payload=payload)
    body=caps.decode(virtual)
    if body[1]%4==bound.ABSENT:
        return virtual
    values=body[7]
    selected=[a.group_nodes[key,pos] for pos,_ in values]
    inner=[_inner(node,a.raw,lo,hi,latest) for node in selected]
    prev=_previous(body,len(values),latest)
    prior=None
    before=None
    if prev is not None:
        before=a.group_nodes[key,prev[0]].ref
        require(before.last<lo and TreeHash.leaf(before.encode())==prev[1],'unverified group overlapping the lower cutoff')
        prior=compact_ref(before)
        prev[1]=None
    body[7]=None
    original=caps.encode([b'BGquery1',body,inner,prior])
    if basic:
        return original
    variants=[original]
    recipe=[]
    positions,payload=[],[]
    for item in inner:
        if item[0]==0:
            n=len(item[2])
            positions.extend(ordered_positions.decode(lo,hi,n,item[1]))
            payload.extend(item[2])
            recipe.append(n)
        else:
            recipe.append(item)
    if payload:
        variants.append(caps.encode([b'BGquery2',body,recipe,prior,
                                     ordered_positions.encode(lo,hi,positions),payload]))
    if (before is None or before.count==1) and all(
            node.ref.count==1 and lo<=node.ref.first<hi for node in selected):
        if prev is not None:
            prev[1]=before.root
        body[1]+=12
        body[7]=[[node.ref.first,a.raw[node.ref.first]] for node in selected]
        variants.append(caps.encode(body))
    return min(variants,key=len)


def _singletons(source,latest_roots,view,request,outer,unit_read):
    index,size,raw,key,lo,hi,latest,expected=request
    require(len(outer)>=9 and 12<=outer[1]<24 and outer[1]%4!=bound.ABSENT and
            type(outer[7]) is list and (not latest or len(outer[7])<=1),'invalid original singleton group answer')
    outer[1]-=12
    output=outer[7]
    values=[]
    for item in output:
        require(type(item) is list and len(item)==2 and uint(item[0]) and lo<=item[0]<hi and type(item[1]) is bytes,
                'incorrect original singleton group payload')
        ref=hist.atom(item[0],TreeHash.leaf(item[1]))
        values.append([item[0],ref.encode()])
    prior=_previous(outer,len(values),latest)
    if prior is not None:
        require(type(prior) is list and len(prior)>=2 and uint(prior[0]) and prior[0]<lo,
                'overlapping singleton predecessor')
        ref=hist.Ref(prior[0],prior[0],1,prior[1])
        prior[1]=TreeHash.leaf(ref.encode())
    outer[7]=values
    found=unit_read(source,latest_roots,view,[index,size,raw,key,0 if latest else lo,hi,latest,expected],caps.encode(outer))
    require(found==tuple((p,v) for p,v in values),'different singleton group chronology')
    return tuple((pos,data) for pos,data in output)


def read(source,latest_roots,view,request,packet):
    require(not isinstance(source,rows.VerifiedSource) or isinstance(source,rows.VerifiedGroupSource),
            'use a source certified for original posting groups')
    return _read(source,latest_roots,view,request,packet,bound.read_units)


def _read(source,latest_roots,view,request,packet,unit_read):
    index,size,raw,key,lo,hi,latest,expected=request
    require(uint(lo) and uint(hi) and lo<=hi<=size and type(latest) is bool,'invalid original group window')
    data=caps.decode(packet)
    require(type(data) is list and data,'incorrect grouped query')
    if len(data)>=2 and type(data[1]) is int and data[1]>=12:
        return _singletons(source,latest_roots,view,request,data,unit_read)
    if data[0] not in (b'BGquery1',b'BGquery2'):
        require(len(data)>=2 and type(data[1]) is int and data[1]%4==bound.ABSENT,'expected a birth exclusion')
        return unit_read(source,latest_roots,view,request,packet)
    require(len(data)==(4 if data[0]==b'BGquery1' else 6) and type(data[1]) is list and len(data[1])>=9 and data[1][7] is None
            and type(data[1][1]) is int and data[1][1]%4!=bound.ABSENT and type(data[2]) is list
            and (not latest or len(data[2])<=1),'incorrect grouped original boundary')
    _,outer,inner,prior=data[:4]
    packed= data[0]==b'BGquery2'
    if packed:
        payload=data[5]
        require(type(payload) is list and 0<len(payload)<=hi-lo,'incorrect packed original group count')
        positions=ordered_positions.decode(lo,hi,len(payload),data[4])
    cursor=0
    refs,answer=[],[]
    for item in inner:
        if packed and type(item) is int:
            require(0<item<=len(payload)-cursor and (not latest or item==1),'incorrect full group partition')
            pieces=[]
            items=[]
            for j in range(item):
                pos,body=positions[cursor],payload[cursor]
                require(type(body) is bytes,'malformed packed original record')
                hist.carry(j,pieces,hist.atom(pos,TreeHash.leaf(body)),hist.join)
                items.append((pos,body));cursor+=1
            ref=hist.fold(pieces,hist.join)
        else:
            ref,items=_recover(item,lo,hi,latest)
        require(not refs or refs[-1].last<ref.first,'overlapping original posting groups')
        refs.append(ref)
        answer.extend(items)
    require(not packed or cursor==len(payload),'unused packed original payload')
    previous=_previous(outer,len(refs),latest)
    if previous is None:
        require(prior is None,'unused predecessor group')
    else:
        ref=history.exact_ref(prior)
        require(type(previous) is list and len(previous)>=2 and previous[0]==ref.first and previous[1] is None
                and ref.last<lo,'skipped a group at the lower original cutoff')
        previous[1]=TreeHash.leaf(ref.encode())
    low=0 if latest else min(lo,refs[0].first) if refs else lo
    values=[[ref.first,ref.encode()] for ref in refs]
    outer[7]=values
    checked=unit_read(source,latest_roots,view,[index,size,raw,key,low,hi,latest,expected],caps.encode(outer))
    require(checked==tuple((pos,v) for pos,v in values),'different original group sequence')
    return tuple(answer)
