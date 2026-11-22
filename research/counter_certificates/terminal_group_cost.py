"""Build and independently hash exact per-key group bracketings at the same marked publications."""

from collections import defaultdict
from hashlib import sha256
import json
from struct import pack
from time import perf_counter

from alphabetic_group_history import History
from check_alphabetic_large import independent_graft
from check_shared_window_service import open128
from checkpoint_manifest import from_leaves
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from linear_belt import Manager
import nested_binary_control as bi
import nested_postings as hist
import nested_terminal as typed
from packed_digit_runs import require
from scaled_go_direct_source import CALENDAR, SIZE, original
from shared_window_genesis import write_keys
from single_posting_merkle import Directory


METHODS=('mmb','rfc','slot')
ROLES=('all','final')


def source(case):
    if case=='go49152':
        from pathlib import Path
        from checkpoint_service import State
        folder=Path('tmp/go-scaled-direct-2026-11-22')
        trust,_,_,_,rows,_,_=original()
        encoded=(folder/'native-labels.cbor').read_bytes()
        info=json.loads((folder/'source.json').read_bytes())
        require(sha256(encoded).hexdigest()==info['labels_digest'] and len(rows)==SIZE,'different validated Go source')
        labels=caps.decode(encoded)
        expected={i:State.decode(v) for i,v in enumerate(caps.decode((folder/'views.cbor').read_bytes()))}
        return rows,labels,CALENDAR,trust.policy,expected
    if case=='sabre128':
        s=open128('sabre')
        states=s.views['ordinary']
        return s.raw,s.labels,tuple(v.size for v in states[1:]),s.trust.policy,dict(enumerate(states))
    require(case=='uneven','unknown group experiment')
    rows=[];labels=[];ends=[]
    # A generic repeat-heavy trace with one hot key and unequal, immutable group sizes.
    for i in range(2048):
        n=(1,1,3,5,17,2,31,4,11,1,7,9)[i%12]
        for j in range(n):
            rows.append(pack('>II',i,j))
            names=[b'hot']
            if j%3==0:names.append(f'region-{i%31}'.encode())
            if (i+j)%11==0:names.append(f'rotating-{(7*i+j)%13}'.encode())
            labels.append(names)
        ends.append(len(rows))
    return rows,labels,tuple(ends),bytes(32),{}


def normalize(case):
    rows,labels,ends,policy,expected=source(case)
    leaves=[TreeHash.leaf(x) for x in rows]
    entries=[];start=0;joins=0;distinct=set();unique_atoms=set()
    def observe(node):
        if node.children:
            a,b=node.children
            distinct.add((a.ref,b.ref));observe(a);observe(b)
        else:unique_atoms.add((node.ref.first,node.value))
    for frame,end in enumerate(ends,1):
        _,nodes=from_leaves(policy,start,leaves[start:end],labels[start:end])
        for k,n in nodes:
            entries.append((frame,k,n.ref));joins+=n.ref.count-1;observe(n)
        start=end
    keys=sorted({k for _,k,_ in entries});ids={k:i for i,k in enumerate(keys)}
    material=[(frame,ids[k],r) for frame,k,r in entries]
    count=sum(r.count for _,_,r in entries)
    require(count-joins==len(entries),'incorrect normalization counts')
    return material,keys,expected,dict(frames=len(ends),records=len(rows),raw_bytes=sum(map(len,rows)),
            raw_leaf_hashes=len(rows),raw_leaf_hash_input_bytes=sum(map(len,rows))+len(rows),
            raw_leaf_sha_blocks=sum((len(v)+10+63)//64 for v in rows),occurrences=count,groups=len(material),keys=len(keys),
            emitting_positions=len(unique_atoms),ordinary_inner_joins=joins,distinct_inner_join_preimages=len(distinct),
            shared_normalization_blocks=len(unique_atoms)+3*joins,content_shared_normalization_blocks=len(unique_atoms)+3*len(distinct),
            unique_group_refs=len({r for _,_,r in material}),public_calendar=ends,
            certified_historical_sizes=([0,16,20,128] if case=='go49152' else ([0,*ends] if case=='sabre128' else [])))


class RFC:
    def __init__(self,join):
        self.count=0;self.peaks=[];self.join=join
    def append(self,node):
        hist.carry(self.count,self.peaks,node,self.join);self.count+=1
    def root(self):return hist.fold(self.peaks,self.join)


def hash_oracle(entries,keys,expected,ends):
    states=[{} for _ in METHODS];inputs=defaultdict(list);all_trace={m:sha256() for m in (*METHODS,'typed','native-head')}
    last={m:{} for m in all_trace};directory=Directory();updates={};seen_frames=set();index=0
    require(not expected or directory.root==expected[0].mapping,'different original BI genesis')
    def clean(frame):
        if frame:
            write_keys(directory,updates)
            if expected:require(directory.root==expected[frame].mapping,'different real published BI directory')
            updates.clear();seen_frames.add(frame)
    for frame,k,r in entries:
        if frame!=index:
            # Some original releases can contain no groups; their dictionary stays the same.
            for j in range(index,frame):clean(j)
            index=frame
        if k not in states[0]:
            states[0][k]=typed.Frontier();states[1][k]=RFC(hist.join);states[2][k]=History(hist.join)
        outer=states[0][k].append_leaf(r);states[1][k].append(r);states[2][k].append(r,(r.count-1).bit_length())
        head=bi.head(outer);updates[keys[k]]=head
        values={'mmb':outer.ref.encode(),'typed':outer.encode(),'native-head':head.encode()[1:],
                'rfc':states[1][k].root().encode(),'slot':states[2][k].root().encode()}
        for m,value in values.items():
            all_trace[m].update(pack('>I',k)+value);last[m][k]=value
        inputs[k].append(r)
    for j in range(index,len(ends)+1):clean(j)
    for k,values in inputs.items():
        direct,_=independent_graft([(r,(r.count-1).bit_length()) for r in values],hist.join)
        require(direct.encode()==last['slot'][k],'noncanonical final alphabetic slot root')
    final={m:sha256(b''.join(pack('>I',k)+d[k] for k in range(len(keys)))).hexdigest() for m,d in last.items()}
    return {'all':{k:h.hexdigest() for k,h in all_trace.items()},'final':final},dict(
        checked_frames=len(seen_frames),checked_real_BI_roots=len(expected),final_perkey_MMB_inputs=sum(t.count for t in states[0].values()),
        current_mmb_peaks=sum(t.peaks.live() for t in states[0].values()),mmb_native_manager_joins=sum(t.joins for t in states[0].values()),
        current_mmb_regions=sum(t.regions.live() for t in states[0].values()),
        current_mmb_pairs=sum(len(t.pairs) for t in states[0].values()),
        current_rfc_peaks=sum(len(t.peaks) for t in states[1].values()),current_slot_peaks=sum(len(t.peaks) for t in states[2].values()),
        current_slot_virtual_ends=sum(h.size for h in states[2].values()),max_slot_end=max(h.size for h in states[2].values()))


class Ops:
    empty=None
    def __init__(self,count):
        self.leaves=count;self.pairs=[];self.ids={};self.calls=0
    def join(self,a,b):
        self.calls+=1;key=a,b
        result=self.ids.get(key)
        if result is None:
            result=self.leaves+len(self.pairs);self.ids[key]=result;self.pairs.append(key)
        return result


def graph(entries,keys,method,role,*,content=False):
    n=len(entries);ops=Ops(n);states={};output=[];aliases={}
    need_all=role=='all'
    for i,(_,k,r) in enumerate(entries):
        leaf=aliases.setdefault(r,i) if content else i
        if k not in states:
            if method=='mmb':states[k]=Manager(ops,False,(1<<64)-1)
            elif method=='rfc':states[k]=RFC(ops.join)
            else:states[k]=History(ops.join)
        state=states[k]
        if method=='mmb':state._append_value(leaf)
        elif method=='rfc':state.append(leaf)
        else:state.append(leaf,(r.count-1).bit_length())
        if need_all:
            ref=state.root if method=='mmb' else state.root()
            output.append((k,ref))
    if not need_all:
        for k in range(len(keys)):
            state=states[k]
            output.append((k,state.root if method=='mmb' else state.root()))
    # An exact direct SHA plan omits speculative work and reuses every identical subexpression.
    needed=set();todo=[v for k,v in output]
    while todo:
        x=todo.pop()
        if x in needed:continue
        needed.add(x)
        if x>=n:todo.extend(ops.pairs[x-n])
    compact={};pairs=[]
    def slot(i):return i if i<n else compact[i]
    for offset,(a,b) in enumerate(ops.pairs,n):
        if offset not in needed:continue
        compact[offset]=n+len(pairs);pairs.append((slot(a),slot(b)))
    selected=[(k,slot(node)) for k,node in output]
    return pairs,selected,dict(direct_joins=len(pairs),actual_online_calls=ops.calls,
                distinct_requested_or_speculated=len(ops.pairs),unique_input_refs=sum(i<n for i in needed),
                head_count=len(output),unique_output_expressions=len({node for k,node in output}),
                immutable_joint_nodes=len(pairs))


def export(case,root):
    out=root/case;out.mkdir(parents=True,exist_ok=True)
    entries,keys,expected,meta=normalize(case)
    trusted,mem=hash_oracle(entries,keys,expected,meta['public_calendar'])
    blob=bytearray(b'GBdata01'+pack('>II',len(entries),len(keys)))
    for frame,k,r in entries:blob.extend(pack('>II',frame,k)+r.encode())
    (out/'groups.bin').write_bytes(blob)
    result={}
    for role in ROLES:
        results={}
        for method in METHODS:
            start=perf_counter();pairs,outputs,price=graph(entries,keys,method,role)
            price['python_geometry_seconds']=perf_counter()-start
            if role=='final':require(len(pairs)==len(entries)-len(keys),'nonminimal final outer hash graph')
            buf=bytearray(b'GBplan01'+pack('>III',len(entries),len(pairs),len(outputs)))
            for a,b in pairs:buf.extend(pack('>II',a,b))
            for k,i in outputs:buf.extend(pack('>II',k,i))
            (out/(method+'-'+role+'.bin')).write_bytes(buf)
            _,_,sharing=graph(entries,keys,method,role,content=True)
            results[method]=dict(perkey=price,content_shared=sharing,expected_ref_digest=trusted[role][method])
        result[role]=results
    values=dict(case=case,source=meta,source_digest=sha256(blob).hexdigest(),oracle=trusted,space=mem,roles=result)
    (out/'oracle.json').write_text(json.dumps(values,indent=2)+'\n')
    return values
