"""Verify matched full-output historical batches under an already independently enrolled original source."""

from hashlib import sha256
from pathlib import Path
import sys
from time import process_time

import backward_radix_service as rd
from compare_backward_aux import avl_read,fq_read
from compare_backward_joint import batch_read
from compare_backward_origin import answer_hash
from compare_backward_paid import radix_fields,stock_expand
from compare_backward_windows import raw_read,stock_read,eval_post
from compare_backward_workload import compress,decompress
from external_prefix_caps import encode,decode
from grouped_incidence_avl import Pin as AVLPin
import grouped_incidence_neighbor_query as avl
from incidence_directory import Pin as FQPin
import incidence_query as fq
from packed_digit_runs import require


def wire(arm,material,common,raw_compressed):
    index=[arm,material]
    separate,ic=compress(index)
    separate=b'CS'+len(separate).to_bytes(4,'big')+separate+raw_compressed
    whole,wc=compress([index,common],major=len(raw_compressed)>200000)
    return min(((separate,'split/'+ic),(whole,'whole/'+wc)),key=lambda x:len(x[0]))


def unpack(packet):
    if packet[:2]!=b'CS':return decompress(packet)
    n=int.from_bytes(packet[2:6],'big');require(0<n<len(packet)-6,'bad split protocol')
    return [decompress(packet[6:6+n]),decompress(packet[6+n:])]


def receive(scope,question,packet):
    _,e,n,rawroot,allq=question
    require(type(e) is int and e>0 and n==scope[0] and rawroot==scope[1] and
            len({q[0] for q in allq})==len(allq) and all(isinstance(q[0],bytes) and type(q[1]) is int and
              type(q[2]) is int and 0<=q[1]<=q[2]<=n and type(q[3]) is bool for q in allq),'wrong original old context')
    (arm,proof),raw=unpack(packet)
    answers=raw_read(rawroot,n,allq,raw);qs=[];matches=[]
    for q,hits in zip(allq,answers,strict=True):
        if q[1]==q[2]:require(not hits,'nonempty result on an empty interval')
        else:qs.append(q);matches.append(hits)
    if not qs:
        require(arm=='empty' and proof is None,'extra zero-window evidence')
        return answers
    names=[q[0] for q in qs]
    if arm in ('rd','hyp','vi'):
        mode,point,pages=proof
        require(len(pages)==len(qs),'incomplete posting opening set')
        derived={q[0]:eval_post(q,n,form,hits) for q,hits,form in zip(qs,matches,pages,strict=True)}
        if mode in (2,3):
            if arm=='vi':mode,point=stock_expand(mode,point,names,derived)
            else:
                mode-=2
                point=radix_fields(point,names,mode,derived)
        if arm=='vi':
            vals=stock_read(scope[5],names,[mode,point])
        elif arm=='rd' and mode in (4,5):
            from backward_radix_joint import check
            if mode==5:point=radix_fields(point,names,4,derived)
            vals=check(scope[2],scope[3],names,1,point)
        elif arm=='hyp':
            require(mode==1,'unrecognized address feed')
            vals=batch_read(scope[2],scope[4],names,1,point,'address')
        elif mode==0:
            require(len(point)==len(names),'incomplete native point set')
            vals={}
            for k,item in zip(names,point,strict=True):
                row=rd.read_key(scope[2],scope[3],k,1,item)
                vals[k]=None if row is None else row.post
        else:
            require(mode==1,'unrecognized hashed row proof')
            vals=batch_read(scope[2],scope[3],names,1,point,'native')
        require(vals==derived,'an uncounted native posting root differs from its genuine name binding')
    elif arm in ('fq','avl'):
        mode,items=proof
        pin=FQPin(*scope[6]) if arm=='fq' else AVLPin(*scope[7])
        if mode==1:
            (fq_read if arm=='fq' else avl_read)(pin,qs,items,matches)
        else:
            require(mode==0 and len(items)==len(qs),'incomplete ordinary membership batch')
            for q,material,want in zip(qs,items,matches,strict=True):
                k,lo,hi,last=q;bodies=[b for _,b in want]
                actual=(fq.read(pin,'frequency',n,k,lo,hi,material,bodies,latest=last) if arm=='fq' else
                        avl.read(pin,n,k,lo,hi,material,bodies,latest=last))
                require(actual==want,'different occurrence owners or values')
    else:
        raise ValueError('unrecognized authenticated comparator')
    return answers


def verify_bundle(scope_path,queries_path,folder,suffix=''):
    require(suffix in ('','.guard'),'unknown test packet role')
    scopes=decode(Path(scope_path).read_bytes());qs=decode(Path(queries_path).read_bytes())
    out=[]
    for i,q in enumerate(qs):
        for arm in ('rd','hyp','vi','fq','avl'):
            packet=(Path(folder)/f'{i}.{arm}{suffix}').read_bytes()
            start=process_time();answer=receive(scopes[q[1]-1],q,packet);sec=process_time()-start
            out.append([i,arm,answer_hash(answer),sec])
    return out


if __name__=='__main__':
    sys.stdout.buffer.write(encode(verify_bundle(*sys.argv[1:])))
