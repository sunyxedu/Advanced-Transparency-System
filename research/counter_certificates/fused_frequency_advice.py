"""Generate the untrusted frame data from a live original host mapper, without any earlier CARRY or posting hashes."""

import json
import resource
from time import perf_counter,process_time

from build_fused_frequency import AREA
from check_causal_cochange_origin import public
from check_ct_certified_service import policy
from check_frequency_bank_source import saved
import fused_frequency_source as fused
from incidence_directory import AVL,BORN_VALUE
from ordered_catalog_receipt import digest
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from single_catalog_splice import publish
from source_key_classes import partition,source_input


def children_cpu():
    sample=resource.getrusage(resource.RUSAGE_CHILDREN)
    return sample.ru_utime+sample.ru_stime


def run(case,end):
    reference=fused.original(case,end)
    _,trust,wasm,engine,_=public(case)
    wall,cpu,sub=perf_counter(),process_time(),children_cpu()
    old=[]
    born=set()
    start=0;frames=[];prices=[]
    with policy(engine,wasm,trust.policy) as mapper:
        for stop,expected in zip(reference.dates,reference.frames,strict=True):
            records=reference.records[start:stop]
            labels=[mapper([row])[0] for row in records]
            require([set(x) for x in labels]==[set(x) for x in expected.labels],'independent live mapper changed original output')
            table=partition(labels)
            new_names=[k for k in table.keys if k not in born]
            previous=digest(old[0] if old else None)
            old,proof,_=publish(old,[leaf(k,0,BORN_VALUE) for k in new_names],AVL)
            born.update(new_names)
            side=fused.birth_sidecar(previous,table.keys,proof)
            f=source_input(start,records,table)+bytes([2])+side
            require(f==fused.frame(expected,2),'sparse hint compiler depends on a posting hash or an externally trusted label')
            frames.append(f)
            prices.append(dict(end=stop,raw_records=len(records),payload_bytes=sum(map(len,records)),
                               key_class_bytes=len(table.wire()),birth_advice_bytes=len(side),raw_length_words=len(records),
                               frame_bytes=len(f),unique_names=len(table.keys),born=len(new_names)))
            start=stop
    total=dict(case=case,frames=prices,stored_names=len(born),tape_bytes=len(fused.tape(frames)),
               host_parent_cpu_seconds=process_time()-cpu,host_mapper_and_children_cpu_seconds=children_cpu()-sub,
               host_work_wall_seconds=perf_counter()-wall,original_semantic_calls=end,old_posting_hashes_calculated=0)
    saved(AREA/(case+str(end))/'honest-advice.json',total)
    print(json.dumps(total),flush=True)


if __name__=='__main__':
    run('sabre',16);run('go',20)
