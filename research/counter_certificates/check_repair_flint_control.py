"""Price a shared-tree FLINT 3.0.1 general-position control on exactly the same complete Goldilocks syndromes."""

from array import array
from ctypes import CDLL,POINTER,c_int,c_size_t,c_uint64
from hashlib import sha256
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns
import json,os,subprocess
from urllib.request import urlopen
from prefix_moment_archive import P,ROOT,restore_positions,transform

PACKAGES={'libflint18t64':'6a19b0ebc9b2367a605ccd2256052649ccde3ca23d6b821fc884715e1cdd70b7',
          'libflint-dev':'6545da689ac3694555bf07b017ee4d2831f41afbe305d63e9db75c45042b8768'}


def dependency():
    home=ROOT/'flint';home.mkdir(parents=True,exist_ok=True)
    for name,h in PACKAGES.items():
        f=home/(name+'.deb')
        v=f.read_bytes() if f.exists() else urlopen('https://archive.ubuntu.com/ubuntu/pool/universe/f/flint/'+name+'_3.0.1-3.1build1_amd64.deb',timeout=30).read()
        if sha256(v).hexdigest()!=h:raise ValueError('different FLINT package')
        if not f.exists():f.write_bytes(v)
        subprocess.run(['dpkg-deb','-x',f,home],check=True)
    libs=(home/'usr/lib/x86_64-linux-gnu').resolve();out=home/'librepairflint.so'
    subprocess.run(['cc','-O3','-fPIC','-shared','-I',home/'usr/include',Path(__file__).with_name('repair_flint_control.c'),
                    '-L',libs,'-Wl,-rpath,'+str(libs),'-lflint','-o',out],check=True)
    f=CDLL(str(out.resolve())).flint_restore
    f.argtypes=[POINTER(c_uint64),POINTER(c_uint64),c_size_t,POINTER(c_uint64)];f.restype=c_int
    return f


def main():
    if hasattr(os,'sched_getaffinity'):os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    f=dependency();rng=Random(3917);results=[]
    for n in (2,65,512,4096,16384):
        for k in sorted({1,2,min(n,32),n}):
            ids=array('Q',(i+(i//((n+k-1)//k))*3 for i in range(n)))
            truth=array('Q',(rng.randrange(P) for _ in range(n)));tape=array('Q',[0])*(ids[-1]+1)
            for i,x in zip(ids,truth,strict=True):tape[i]=x
            sums=transform(tape,0,0,n);buffer=c_uint64*n;out=array('Q',[0])*n
            record=dict(n=n,runs=1+sum(b>a+1 for a,b in zip(ids,ids[1:])))
            for name in ('flint','cluster','generic'):
                samples=[]
                for _ in range(3):
                    start=process_time_ns()
                    if name=='flint':
                        assert f(buffer.from_buffer(ids),buffer.from_buffer(sums),n,buffer.from_buffer(out))==0
                    else:out=restore_positions(ids,sums,singletons=name=='generic')
                    samples.append((process_time_ns()-start)/1e6);assert out==truth
                record[name+'_ms']=median(samples)
            results.append(record)
    (ROOT/'flint-cost.json').write_text(json.dumps(dict(version='Ubuntu FLINT 3.0.1-3.1build1',cases=results),indent=2)+'\n')
    print(results[-4:])


if __name__=='__main__':main()
