"""Compare genuine conditional step receipts on an exported public-prefix transition."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from time import perf_counter_ns

from ct_semantic_index import verified_journal


def physical_cores(count):
    available = sorted(os.sched_getaffinity(0))
    cores = {}
    for cpu in available:
        path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        core = ((path/"physical_package_id").read_text(),(path/"core_id").read_text())
        cores.setdefault(core,cpu)
    if len(cores)<count:
        raise ValueError("not enough physical CPU cores in the current affinity")
    return list(cores.values())[-count:]


def run(args):
    cores = physical_cores(args.threads)
    assert args.repeats > 0
    environment = dict(os.environ,RAYON_NUM_THREADS=str(args.threads))
    pins = [json.loads(p.read_bytes()) for p in (args.reference_ids,args.proposed_ids)]
    assert pins[0]["source"] == pins[1]["source"] and pins[0]["policy"] == pins[1]["policy"]
    programs = [(args.reference_label,args.reference_program,pins[0]["step"]),
                (f"candidate-{args.bits}",args.proposed_program,pins[1]["step"])]
    rows = []
    for j,example in enumerate(args.examples):
        source = example/"source.receipt"
        assert verified_journal(args.host,pins[0]["source"],source) == (example/"source.expected").read_bytes()
        for repeat in range(args.repeats):
            order = programs if (j+repeat)%2 == 0 else list(reversed(programs))
            for label,program,image in order:
                expected = (example/(label+".expected")).read_bytes()
                data = example/(label+".input")
                output = example/(label+f"-{repeat}.receipt")
                command = ["taskset","-c",",".join(map(str,cores)),args.host,"prove",program,
                           data,output,"succinct",source]
                start = perf_counter_ns()
                completed = subprocess.run(command,env=environment,capture_output=True,text=True)
                elapsed = (perf_counter_ns()-start)/1e9
                if completed.returncode:
                    raise RuntimeError(completed.stderr)
                assert verified_journal(args.host,image,output) == expected
                stats = {k:int(v) for k,v in re.findall(r"(user_cycles|total_cycles|segments|receipt_bytes)=(\d+)",completed.stdout)}
                assert stats.keys() == {"user_cycles","total_cycles","segments","receipt_bytes"}
                result = dict(example=example.name,position=int((example/"position").read_text()),
                              protocol=label,repeat=repeat,seconds=elapsed,**stats)
                rows.append(result)
                print(json.dumps(result),flush=True)
    return dict(cores=cores,source_image=pins[0]["source"],timings=rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("host","reference_ids","reference_program","proposed_ids","proposed_program","output"):
        p.add_argument(name,type=Path)
    p.add_argument("examples",type=Path,nargs="+")
    p.add_argument("--bits",type=int,default=8)
    p.add_argument("--reference-label",choices=["reference","merkle"],default="reference")
    p.add_argument("--threads",type=int,default=8)
    p.add_argument("--repeats",type=int,default=1)
    a=p.parse_args()
    result=run(a)
    a.output.write_text(json.dumps(result,indent=2)+"\n")
