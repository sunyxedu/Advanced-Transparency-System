"""Paired hot, one-core timings of exact original MPT and backward-row proof messages."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from random import Random
from statistics import median
from struct import Struct
import subprocess
from tempfile import TemporaryDirectory

from bench_vindex_native_lifetime import MEAS as OLD_MEASURE, OUT as OLD_RUNS, build as build_original
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES
from stage_backward_radix_native import AREA


ARMS = ("raw-vindex","vindex-full","vindex-full-expanded","vindex-global",
        "full","literal","literal-columns","wavelet","wavelet-columns","wavelet-self","wavelet-self-columns",
        "full-point","literal-columns-point","wavelet-columns-point","wavelet-self-columns-point",
        "verify-vindex","verify-radix","verify-point")
POINT_ARMS = ("raw-vindex","full-point","wavelet-self-point","wavelet-self-columns-point",
              "wavelet-self-lean-point","wavelet-self-lean-columns-point","vpoint-full","vpoint-full-hot",
              "vpoint-branches","vpoint-branches-hot","vpoint-global-hot","vpoint-budget","vpoint-budget-hot")
FIELDS = ("cpu_ns","wall_ns","hops","fresh_sha","sha_blocks","ordinal_fields",
          "wavelet_rank","wavelet_select","stored_words","proof_bytes")
MEASURE = Struct(">10Q")
FLAGS = ["-O3","-march=native","-std=c++20","-Wall","-Wextra","-Werror","-Wno-deprecated-declarations"]


def build():
    local = Path(__file__).resolve().parent
    files = [local/name for name in ("backward_radix_native_bench.cpp","historical_name_wire.hpp","backward_radix_native_files.hpp","vindex_pointonly_native.hpp",
                                     "vindex_native_lifetime_reader.hpp")]
    fingerprint = sha256(b"".join(p.read_bytes() for p in files)+repr(FLAGS).encode()+
                         subprocess.check_output(["c++","--version"])).hexdigest()
    target = AREA/("lookup-"+fingerprint[:16])
    AREA.mkdir(parents=True,exist_ok=True)
    if not target.exists():
        with TemporaryDirectory(dir=AREA) as scratch:
            temporary = Path(scratch)/"result"
            subprocess.run(["c++",*FLAGS,files[0],"-lcrypto","-o",temporary],check=True)
            temporary.replace(target)
    return target


def doubled(data):
    n = int.from_bytes(data[8:12],"big")
    return data[:8]+(2*n).to_bytes(4,"big")+data[12:]+data[12:]


def protocol(arm):
    if "vindex" in arm or arm.startswith("vpoint-"):
        return "vindex"
    if "point" in arm:
        return "point"
    return "radix"


def scan_vindex(blob):
    cursor = 0
    while cursor < len(blob):
        found = blob[cursor+32]
        cursor += 33 + (56 if found else 0)
        length = int.from_bytes(blob[cursor:cursor+4],"big")
        cursor += 4+length
        yield bool(found),length
    assert cursor == len(blob)


def physical(arm,case,base,current):
    sizes = current["file_bytes"]
    if arm.startswith("verify"):
        return dict(pins_bytes=sizes["pins"],other="serialized verification workload only")
    if arm=="raw-vindex":
        return {k:(base/k).stat().st_size for k in ("nodes","roots","values","keys")}
    if arm.startswith("vpoint-"):
        old = OLD_RUNS/case
        files = {"routing/common":old/"routing/common","routing/rank-derived":old/"routing/rank-derived",
                 "post/keys":old/"post/keys","vpoint-values":AREA/case/"vpoint-values"}
        if "budget" in arm:
            files["vpoint-budget"] = AREA/case/"vpoint-budget"
        elif "branches" in arm:
            files["vpoint-branches"] = AREA/case/"vpoint-branches"
        else:
            which = "global" if "global" in arm else "full"
            files["banks/"+which] = old/"banks"/which
        return {k:p.stat().st_size for k,p in files.items()}
    if arm.startswith("vindex-"):
        old = OLD_RUNS/case
        bank = "global" if arm=="vindex-global" else "full"
        return {str(p.relative_to(old)):p.stat().st_size for p in
                [old/"routing/common",old/"routing/rank-derived",old/"banks"/bank,
                 old/"post/keys",old/"post/positions",old/"post/perfect"]}
    required = ["row-roots" if "lean" in arm else "bank"]
    if "self" not in arm:
        required.append("coords")
    if arm.startswith("full"):
        required.extend(("full-index","full-words","literal"))
    else:
        required.append("literal" if arm.startswith("literal") else "wavelet")
    if "columns" in arm:
        required.append("columns")
    if "point" in arm:
        required.extend(("names","lean-values" if "lean" in arm else "values"))
    return {k:sizes[k] if k in sizes else (AREA/case/k).stat().st_size for k in required}


def summary(values):
    ordered = sorted(values)
    return dict(mean=sum(ordered)/len(ordered),median=median(ordered),p95=ordered[(95*len(ordered)-1)//100],max=ordered[-1])


def control(case, arm, binary, old_binary, cpu, folder, temp, warm, measure, spool, inputs):
    previous = arm.startswith("vindex-")
    mode = protocol(arm)
    if previous:
        old = OLD_RUNS/case
        kind = "selected" if arm=="vindex-global" else ("full-expanded" if "expanded" in arm else "full")
        bank = "global" if arm=="vindex-global" else "full"
        cmd = [old_binary,old/"routing",old/"post",old/"banks"/bank,kind,warm["old"],measure,spool]
    else:
        actual = (inputs[mode] if arm.startswith("verify") else OLD_RUNS/case if arm.startswith("vpoint-") else
                  (LARGE if case=="go" else OLD/NAMES[case]/"dated") if arm=="raw-vindex" else "-")
        qfile = warm["new"] if mode=="radix" else warm["named"]
        cmd = [binary,folder,arm,qfile,measure,"-" if arm.startswith("verify") else spool,actual]
    info = subprocess.check_output(["taskset","-c",str(cpu),*cmd],text=True)
    metadata = list(map(int,info.split()))
    if not arm.startswith("verify"):
        assert spool.read_bytes()==inputs[mode].read_bytes(),(case,arm,"changed original bytes")
    fmt = OLD_MEASURE if previous else MEASURE
    all_rows = list(fmt.iter_unpack(measure.read_bytes()))
    count = len(all_rows)//2
    assert len(all_rows)==2*count
    rows = all_rows[count:]
    if previous:
        # Project prior tool's fields onto the common reporting grammar.
        rows = [(r[0],r[1],r[10],r[2],r[4],r[6],0,0,r[8],r[12]) for r in rows]
        resources = dict(open_ns=metadata[0],scratch=metadata[6]+metadata[7]+metadata[8]+metadata[9],
                         decoded_navigation=metadata[15]+metadata[16],major_faults=metadata[14],
                         vmhwm_kib=None,process_reported_maxrss_kib=metadata[12])
    else:
        resources = dict(open_ns=metadata[0],scratch=metadata[1],decoded_navigation=metadata[2],
                         major_faults=metadata[5],vmhwm_kib=metadata[6],process_reported_maxrss_kib=metadata[3])
    return rows,resources


def tamper(case,folder,temp,binary,cpu,arm):
    mode = protocol(arm)
    data = bytearray((folder/(mode+"-answers")).read_bytes())
    if mode=="vindex":
        i = 0
        for found,length in scan_vindex(data):
            i += 33+(56 if found else 0)+4
            if length:
                data[i+length-1] ^= 1
                break
            i += length
    else:
        n = int.from_bytes(data[:4],"big")
        assert n>32
        data[3+n] ^= 1
    bad = temp/"corrupt"
    bad.write_bytes(data)
    qfile = folder/("requests" if mode=="radix" else "named-requests")
    res = subprocess.run(["taskset","-c",str(cpu),binary,folder,arm,qfile,temp/"bad.m","-",bad],
                         capture_output=True,text=True)
    assert res.returncode==1 and res.stderr,(case,arm)
    return res.stderr.strip()


def isolated_files(case,folder,temp,binary,cpu,arm):
    query = temp/"one-name"
    original = (folder/"named-requests").read_bytes()
    name_length = int.from_bytes(original[24:26],"big")
    query.write_bytes(original[:8]+(1).to_bytes(4,"big")+original[12:26+name_length])
    logfile = temp/"opens"
    old = OLD_RUNS/case
    subprocess.run(["strace","-qq","-e","trace=openat","-o",logfile,"taskset","-c",str(cpu),binary,
                    folder,arm,query,temp/"fs.measure","-",old if arm.startswith("vpoint") else "-"],
                   check=True,stdout=subprocess.DEVNULL)
    roots = {folder.resolve(),old.resolve()}
    opened = set()
    for line in logfile.read_text().splitlines():
        if "O_RDONLY" not in line or '"' not in line:
            continue
        file = Path(line.split('"',2)[1]).resolve()
        if file!=query.resolve() and any(root in file.parents for root in roots):
            opened.add(file)
    expected = ({folder/k for k in ("row-roots","wavelet","lean-values","names")} if not arm.startswith("vpoint")
                else {folder/"vpoint-budget",folder/"vpoint-values",old/"post/keys",old/"routing/common",old/"routing/rank-derived"})
    assert opened=={f.resolve() for f in expected},(arm,opened,expected)
    return sorted(str(p.relative_to(Path.cwd())) for p in opened)


def run(case,rounds,cpu,binary,old_binary,point_only=False):
    folder = AREA/case
    meta = json.loads((folder/"manifest.json").read_bytes())
    base = LARGE if case=="go" else OLD/NAMES[case]/"dated"
    hits = [f for f,_ in scan_vindex((folder/"vindex-answers").read_bytes())]
    assert len(hits)==meta["queries"] and sum(hits)==meta["hits"]
    arms = POINT_ARMS if point_only else ARMS
    samples = {arm:[] for arm in arms}
    resource = {arm:[] for arm in arms}
    with TemporaryDirectory(dir=folder) as directory:
        temp = Path(directory)
        warm = {"old":temp/"old.q","new":temp/"new.q","named":temp/"named.q"}
        for k,source in [("old","vindex-queries"),("new","requests"),("named","named-requests")]:
            warm[k].write_bytes(doubled((folder/source).read_bytes()))
        inputs = {p:temp/(p+".gold") for p in ("vindex","point","radix")}
        for p,path in inputs.items():
            data = (folder/(p+"-answers")).read_bytes()
            path.write_bytes(data+data)
        rejected = {arm:tamper(case,folder,temp,binary,cpu,arm) for arm in arms if arm.startswith("verify")}
        files_checked = ({arm:isolated_files(case,folder,temp,binary,cpu,arm) for arm in ("wavelet-self-lean-point","vpoint-budget-hot")}
                         if point_only else {})
        schedule = list(arms)
        Random(20261125).shuffle(schedule)
        for rep in range(rounds):
            order = schedule[rep//2:] + schedule[:rep//2]
            if rep%2:
                order.reverse()
            for arm in order:
                rows,info = control(case,arm,binary,old_binary,cpu,folder,temp,warm,temp/"work",temp/"proof",inputs)
                assert len(rows)==len(hits)
                groups = {"all":rows,"hit":[r for r,b in zip(rows,hits) if b],"absent":[r for r,b in zip(rows,hits) if not b]}
                sample = {key:{field:summary([r[i] for r in cases]) for i,field in enumerate(FIELDS)}
                          for key,cases in groups.items() if cases}
                samples[arm].append(sample)
                resource[arm].append(info)
    results = {}
    for arm in arms:
        groups = {}
        for group,s in samples[arm][0].items():
            groups[group] = {key:{stat:median(row[group][key][stat] for row in samples[arm]) for stat in met}
                             for key,met in s.items()}
        physical_bytes = physical(arm,case,base,meta)
        results[arm] = dict(groups=groups,files=physical_bytes,resources=resource[arm],
                           measured_stage=("independent pinned verifier" if arm.startswith("verify") else
                            "complete native name statement" if "point" in arm or "vindex" in arm else "pre-resolved numeric slot"))
    path = folder/("pointonly-timing.json" if point_only else "timing.json")
    path.write_text(json.dumps(dict(case=case,rounds=rounds,core=cpu,original_queries=len(hits),
       warmup="one identical full request pass immediately before each measured pass",
       unit="nanoseconds per one cold-statement, warm-file producer/verifier call on one thread",
       included="original native proof serialization or verification; point variants include actual old name/predecessor and value fields",
       excluded="POST window/rank and raw bodies, signature or VM installation, OS cold I/O and network",
       inputs=dict(radix=meta["radix_answers_sha256"],point=meta["point_answers_sha256"],vindex=meta["vindex_answers_sha256"]),
       native_binary_sha256=sha256(binary.read_bytes()).hexdigest(),old_binary_sha256=sha256(old_binary.read_bytes()).hexdigest(),
       compiler=subprocess.check_output(["c++","--version"],text=True).splitlines()[0],
       openssl=subprocess.check_output(["openssl","version"],text=True).strip(),platform=platform.platform(),
       model=next(l.split(":",1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("model name")),
       smt_siblings=Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list").read_text().strip(),
       flags=FLAGS,negative_controls=rejected,checked_read_only_inputs=files_checked,measured=results),indent=2)+"\n")
    print(case,len(hits),{arm:round(record["groups"]["all"]["cpu_ns"]["mean"]/1000,2)
                          for arm,record in results.items()},flush=True)


if __name__=="__main__":
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument("cases",nargs="+",choices=NAMES)
    args.add_argument("--rounds",type=int,default=7)
    args.add_argument("--core",type=int,required=True)
    args.add_argument("--point-only",action="store_true",help="compare original VIndex value-only archives and common reference arms")
    args.add_argument("--all-controls",action="store_true",help="run both native comparison suites consecutively")
    a=args.parse_args()
    if a.core not in os.sched_getaffinity(0) or a.rounds<1:
        args.error("unavailable CPU or nonpositive repetitions")
    fresh,old=build(),build_original()
    for case in a.cases:
        run(case,a.rounds,a.core,fresh,old,a.point_only)
        if a.all_controls and not a.point_only:
            run(case,a.rounds,a.core,fresh,old,True)
