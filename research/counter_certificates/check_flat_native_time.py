"""Interleaved native timings for the same SHA-256 source nodes and actual patches on one pinned processor."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from struct import pack
import subprocess

from check_four_slot_workloads import load
from measure_flat_sha_four import OUT
from wide_flat_source_cache import frames,header,make_profile,policy


def tape(records,path):
    previous={};descriptor=None;out=bytearray(b"FSbench1"+pack(">I",len(records)))
    stream=sha256();traffic=0;last=None
    for desc,ordered in records:
        items=dict(ordered)
        replace=descriptor!=desc or items.keys()!=previous.keys()
        raw=desc+b"".join(items.values())
        expected=sha256(raw).digest();last=expected;stream.update(expected)
        k=(len(desc)+32*(len(items)-1))//64 if items else 0
        if replace:
            body=raw;edits=0
        else:
            patches=[pack(">I",len(desc)+32*j)+v for j,(i,v) in enumerate(ordered) if previous[i]!=v]
            body=b"".join(patches);edits=len(patches)
        out.extend(bytes([replace])+pack(">III",len(raw),k,edits)+body+expected)
        traffic+=len(raw)
        descriptor,previous=desc,items
    path.write_bytes(out)
    return stream.hexdigest(),last.hex(),traffic


def timed(records,filename,expected=None):
    path=OUT/(filename+".bench")
    stream,last,total=tape(records,path)
    if expected is not None:
        assert stream==expected
    repeats=max(4,min(750,32_000_000//max(1,total,400*len(records))))
    bin_path=OUT/"flat-sha-patch"
    name=("ordinary","one_last_boundary","all_boundaries")
    values={k:[] for k in name}
    counts={}
    for schedule in ((0,1,2),(1,2,0),(2,0,1)):
        for kind in schedule:
            result=subprocess.check_output([bin_path,path,str(kind),str(repeats)],text=True).split()
            n,cpu,wall,result_hash=result
            assert result_hash==last and counts.setdefault(name[kind],int(n))==int(n)
            values[name[kind]].append([float(cpu),float(wall)])
    return dict(releases=len(records),iterations_per_trial=repeats,root_stream_sha256=stream,
                blocks=counts,median_cpu={k:median(v[0] for v in vs) for k,vs in values.items()},
                median_wall={k:median(v[1] for v in vs) for k,vs in values.items()},samples=values)


def main(which,core):
    OUT.mkdir(exist_ok=True,parents=True)
    binary=OUT/"flat-sha-patch"
    src=Path(__file__).with_name("flat_sha_patch_bench.c")
    if not binary.exists() or binary.stat().st_mtime_ns<src.stat().st_mtime_ns:
        # Independent processes can safely build the same deterministic tool.
        fresh=OUT/("flat-sha-patch-"+str(os.getpid()))
        subprocess.run(["cc","-O3","-Wno-deprecated-declarations",src,"-lcrypto","-o",fresh],check=True)
        fresh.replace(binary)
    allowed=sorted(os.sched_getaffinity(0))
    cpu=allowed[-1] if core is None else core
    os.sched_setaffinity(0,{cpu})
    result=dict(cpu=cpu,openssl=subprocess.check_output(["openssl","version"],text=True).strip(),methods={})
    if which=="hot":
        for m in (4,16,64,256,1024):
            objects={i:sha256(pack(">I",i)).digest() for i in range(m)};obs=[]
            for t in range(300):
                objects[m-1]=sha256(b"latest"+pack(">II",m,t)).digest()
                obs.append((b"SFbenchOddHdr",tuple(objects.items())))
            d=timed(obs,f"hot-{m}")
            result["methods"][m]=d
            print(which,m,d["blocks"],d["median_cpu"],flush=True)
    else:
        dates,edits,roots,_=load(which,0 if which=="go" else 32)
        base=frames(edits,roots)
        earlier=json.loads((OUT/(which+"-wide.json")).read_bytes())
        for bits in (2,4,6,8):
            count=1<<bits;order=tuple(range(count));rule=policy(order)
            profiles,_=make_profile(base,bits)
            records=[]
            for cells,changed in profiles:
                desc=header(bits,sum(1<<s for s in cells),rule)
                pairs=tuple((i,base.nodes[cells[i]].digest) for i in order if i in cells)
                records.append((desc if pairs else b"SFempty1"+desc,pairs))
            original=earlier["method_fanouts"][str(count)]["policies"]["numeric"]
            d=timed(records,f"{which}-{count}",original["flat_stream_sha256"])
            assert d["blocks"]==dict(ordinary=original["full_blocks"],one_last_boundary=original["one_last_cut_blocks"],
                                     all_boundaries=original["cached_flat_blocks"])
            result["methods"][count]=d
            print(which,count,d["blocks"],d["median_cpu"],flush=True)
    (OUT/(which+"-native.json")).write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("go","sabre","argon","hot"));p.add_argument("--core",type=int)
    a=p.parse_args();main(a.case,a.core)
