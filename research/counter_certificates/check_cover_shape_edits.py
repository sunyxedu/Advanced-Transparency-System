"""Independent ordered-tree metrics and host cross-language vectors for the causal shape verifier."""

import argparse
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

import cover_shape_edits as shape
from ct_cold_disclosure import TreeHash
from monotone_graph import field
from original_extension_indexes import build_case
from pascal_range_index import Layout
import flat_sorted_source as flat
import snapshot_hash_archive as native
import sorted_batch_edit as edits
from weighted_group_dictionary import branch


def metrics(directions):
    if not directions:return 0,0,0,0
    high=window=0
    for left,right in directions:
        high=max(high,right);window=max(window,high+left)
    return max(l+r for l,r in directions),max(l for l,r in directions),max(r for l,r in directions),window


@lru_cache(None)
def shapes(n):
    if n==1:return [(shape.LEAF,[(0,0)])]
    result=[]
    for size in range(1,n):
        for a,dirs in shapes(size):
            for b,more in shapes(n-size):
                d=[(l+1,r) for l,r in dirs]+[(l,r+1) for l,r in more]
                s=shape.Shape.join(a,b);assert (s.height,s.left,s.right,s.window)==metrics(d);result.append((s,d))
    assert len({s.seal for s,_ in result})==len(result)
    return result


def checked_file(out,case=None,end=None):
    table=[];bad=[]
    def checked(tag,wire,answer,job,*,negative=False):
        if negative:
            try:job()
            except (ValueError,AssertionError,IndexError):pass
            else:raise AssertionError('invalid native shape accepted')
        else:assert job()==answer
        (bad if negative else table).append(bytes([tag,int(negative)])+field(wire))
    def edit(tape,side,old,n,new,*,reject=False):
        wire=field(tape or None)+field(side or None)+old.encode()+pack('>I',n)+new.encode()
        checked(0,wire,new,lambda:shape.apply(tape,side,old,n),negative=reject)
    def freeze(tape,old,prior,new,later,*,reject=False):
        wire=field(tape)+pack('>Q',old[0])+old[1]+prior.encode()+pack('>Q',new[0])+new[1]+later.encode()
        checked(1,wire,(*new,later),lambda:shape.read_freeze(tape,*old,prior),negative=reject)
    p=native.Archive();before=p.snapshot(0);old=(0,TreeHash.empty);prior=shape.EMPTY;rows=[];cache={};sizes=[]
    edit(b'',b'',prior,0,prior);edit(b'',b'SHside01',prior,0,prior,reject=True)
    empty=shape.freeze(before,before);freeze(empty,old,prior,old,prior)
    if case:
        s=build_case(case,end);material=flat.Material(s,native.Archive());stream=[(c.size,z) for c,z in zip(material.cuts[1:],material.records,strict=True)]
    else:
        stream=[(i+1,[(i*13%29,i,sha256(str(i).encode()).digest())]) for i in range(22)]
    for raw_size,fresh in stream:
        p.publish(raw_size,fresh);after=p.snapshot(len(p.heads)-1);tape=edits.generate(before,after,fresh)
        side=shape.sidecar(before,tape,cache);current=shape.describe(after,cache);rows.extend(fresh)
        assert edits.verify(before.head,raw_size,fresh,tape)==(after.head.count,after.head.digest)
        edit(tape,side,prior,len(fresh),current)
        if fresh:
            edit(tape+b'\x00',side,prior,len(fresh),current,reject=True)
            edit(tape,side+b'X',prior,len(fresh),current,reject=True)
            if len(side)>8:
                edit(tape,side[:-1]+bytes([side[-1]^1]),prior,len(fresh),current,reject=True)
                edit(tape,side[:8]+b'\x80'*10+side[8:],prior,len(fresh),current,reject=True)
        old=(after.head.count,after.head.digest)
        if old[0]:
            dst=Layout(rows,'exact');known=shape.describe(dst);assert known.window==dst.worst_interval()[0]
            f=shape.freeze(after,dst);new=(dst.count,dst.digest);freeze(f,old,current,new,known)
            freeze(f+b'X',old,current,new,known,reject=True)
            freeze(f[:-1]+bytes([f[-1]^1]),old,current,new,known,reject=True)
            sizes.append((raw_size,old[0],len(tape),len(side),current.height,current.window,len(f),known.height,known.window))
        before,prior=after,current
    terms=table+bad;out.write_bytes(b'SHtest01'+pack('>I',len(terms))+b''.join(terms))
    return dict(accepted=len(table),rejected=len(bad),shape_cache_nodes=len(cache),sizes=sizes)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=Path('tmp/causal-shape-2026-11-22'));a=p.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    result={k:checked_file(a.out/(k+'.vectors'),*(args or ())) for k,args in [('synthetic',None),('go144',('go',144)),('sabre464',('sabre',464))]}
    result['catalan_shapes']=sum(len(shapes(i)) for i in range(1,10));print(json.dumps(result,sort_keys=True))
