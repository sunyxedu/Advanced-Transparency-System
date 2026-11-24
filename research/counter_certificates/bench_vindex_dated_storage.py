"""Produce the same verified original historical MPT proof bytes in matched fresh index readers."""

from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from time import perf_counter,process_time

from check_vindex_dated_storage import AREA,LARGE,LONG,OLD,reader
from ct_semantic_index import varint
import external_prefix_caps as caps
from packed_digit_runs import require
from vindex_dated_storage import Source
from vindex_external_audit import NODE,U64,VALUE,bit,valid_name


class Original:
    """The pre-existing path-copy file, with the same mmap/pread access policy as the packed formats."""
    def __init__(self,path,mapped):
        self.files={kind:Source(path/kind,mapped=mapped,meter=False) for kind in ('nodes','roots','values','keys')}
        self.epochs=self.files['roots'].size//8-1

    def close(self):
        for f in self.files.values():
            f.close()

    def node(self,i):
        return NODE.unpack(self.files['nodes'].take((i-1)*NODE.size,NODE.size))

    def lookup(self,e,key):
        require(valid_name(key) and type(e) is int and 0<=e<=self.epochs,'bad original point request')
        i=U64.unpack(self.files['roots'].take((self.epochs-e)*8,8))[0]
        if not i:
            return None,b'',None
        trail=[]
        _,_,code,a,b,_=self.node(i)
        while code:
            test=code-1
            i,peer=(b,a) if bit(key,test) else (a,b)
            trail.append(varint(test)+self.node(peer)[-1])
            _,_,code,a,b,_=self.node(i)
        size=int.from_bytes(self.files['keys'].take(a,2),'big')
        other=self.files['keys'].take(a+2,size)
        data=VALUE.unpack(self.files['values'].take(b,VALUE.size))
        prefix=b'' if other==key else varint(size)+other+b' '+data[-1]
        return (data[-1] if other==key else None),prefix+b''.join(reversed(trail)),(data if other==key else None)


def workload(name):
    if name=='go262144':
        frames=json.loads((LONG/'all-multi-responses.json').read_bytes())
        qs=[(i,k.encode()) for i,row in enumerate(frames,1) for k in sorted(row['Windows'])]
    else:
        frames=[json.loads(line) for line in (OLD/name/'upstream.jsonl').read_text().splitlines()]
        qs=[(i,q['Key'].encode()) for i,row in enumerate(frames) for q in row['Queries']]
    Random(91823).shuffle(qs)
    return qs


def trial(name,mode,backend,core):
    os.sched_setaffinity(0,{core})
    p=AREA/name
    src=LARGE if name=='go262144' else OLD/name/'dated'
    qs=caps.decode((p/'original-questions').read_bytes())
    tic=process_time()
    if mode=='old-66':
        db=Original(src,backend=='mmap')
    else:
        db=reader(p,src,mode.removesuffix('-derived'),leaf_hashes=not mode.endswith('-derived'),meter=False,mapped=backend=='mmap')
    opened=process_time()-tic
    h=sha256()
    start=perf_counter()
    tic=process_time()
    for e,k in qs:
        value,wire,_=db.lookup(e,k)
        h.update(b'\0' if value is None else b'\1'+value)
        h.update(varint(len(wire)))
        h.update(wire)
    cpu=process_time()-tic
    wall=perf_counter()-start
    db.close()
    print(json.dumps(dict(cpu=cpu,wall=wall,open_cpu=opened,proof_hash=h.hexdigest(),queries=len(qs))))


def bench(name,backend,core,*,calendar=False):
    p=AREA/name
    qs=workload(name)
    (p/'original-questions').write_bytes(caps.encode(qs))
    names=['old-66','direct','block','rank','rank-local','direct-derived','rank-local-derived'] if not calendar else [
           'old-66','direct','rank-local','calendar','calendar-derived']
    results={n:[] for n in names}
    digests=set()
    for j in range(3):
        rotation=(3*j)%len(names)
        for mode in names[rotation:]+names[:rotation]:
            got=subprocess.run([sys.executable,Path(__file__).resolve(),'trial',name,mode,backend,str(core)],capture_output=True)
            require(got.returncode==0,got.stderr.decode(errors='replace'))
            data=json.loads(got.stdout)
            require(data['queries']==len(qs),'different targets in timed original producer')
            digests.add(data['proof_hash'])
            results[mode].append(data)
    require(len(digests)==1,'original responses differed between timed archives')
    values={k:dict(cpu=median(d['cpu'] for d in its),wall=median(d['wall'] for d in its),trials=its) for k,its in results.items()}
    addon='-calendar' if calendar else ''
    (p/(backend+addon+'-timings.json')).write_text(json.dumps(dict(core=core,results=values,queries=len(qs),hash=digests.pop()),indent=2)+'\n')
    print(name,backend,[(k,round(v['cpu'],4)) for k,v in values.items()],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='trial':
        trial(sys.argv[2],sys.argv[3],sys.argv[4],int(sys.argv[5]))
    else:
        bench(sys.argv[1],sys.argv[2],int(sys.argv[3]),calendar='--calendar' in sys.argv[4:])
