"""Cold original data, shared rank invariants and actual query margins independently checked on each panel."""

from collections import Counter
from copy import deepcopy
from hashlib import sha256
from math import log2,isclose
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from carry_splice_reader import unpack
from check_carry_splice_source import compress
from check_catalog_splice_source import collect
from check_grouped_incidence_avl import AREA as ORDERED
from check_multikey_incidence import AREA
from bench_incidence_directory import OUT as BANKS,source_batches
from external_prefix_caps import decode,encode
from multikey_incidence_merkle import active
from packed_digit_runs import require


CODE=Path(__file__).with_name("multikey_incidence_reader.py").resolve()


def isolated(public,wires,expected=None):
    with TemporaryDirectory() as tmp:
        r=subprocess.run([sys.executable,CODE],input=encode([public,wires]),cwd=tmp,capture_output=True)
    if expected is None:
        require(r.returncode!=0,"accepted a modified genuine transaction")
        return
    if r.returncode:raise ValueError(r.stderr.decode(errors="replace")[-1200:])
    values=decode(r.stdout)
    require(len(values)==len(wires) and all(sha256(encode(batch)).hexdigest()==expected for batch in values),
            "detached reader returned nonmatching original bytes")


def run(case):
    folder=AREA/case
    data=json.loads((folder/"report.json").read_bytes());vindex=json.loads((folder/"vindex.json").read_bytes())
    rows,_,dates,_,approved,_,_=collect(case);frame=source_batches(rows,approved,dates)
    w=Counter(k for block in frame[:data["epoch"]] for k,values in block)
    fields={s:decode((BANKS/case/(s+".pins")).read_bytes())[data["epoch"]-1] for s in ("fixed","frequency")}
    fields["ordered"]=decode((ORDERED/"neighbors"/case/"pins").read_bytes())[data["epoch"]-1]
    margin=Counter();occ=entropy=sum_local=0;checked=0;negative=[];artifacts={}
    for k,summary in data["panels"].items():
        sub=folder/k;e,t,raw,qs=decode((sub/"request").read_bytes())
        pos=sorted(set(active(qs))&w.keys());g=len(pos)
        margin.update(pos);occ+=g;entropy+=g*log2(g) if g else 0
        sum_local+=summary["weighted_batch_KL_bits"]
        for s in ("fixed","frequency","ordered","vindex"):
            pin=bytes.fromhex(vindex[k]["raw_map_root"]) if s=="vindex" else fields[s]
            public=[s,e,t,raw,pin,qs]
            ids=["VIunion1","VIpoint1"] if s=="vindex" else [s+"-"+m for m in ("joint","samepost","individual")]
            wires=[(sub/(x+".wire")).read_bytes() for x in ids]
            artifacts.update((str((sub/(x+".wire")).relative_to(folder)),sha256(blob).hexdigest())
                             for x,blob in zip(ids,wires,strict=True))
            isolated(public,wires,summary["original_answers_sha256"]);checked+=len(wires)
            if k not in ("mixed_absences","repeated_windows") or s=="vindex":continue
            good=unpack(wires[0])
            for label in ("record","raw_path","proof","guard_or_rank","duplicate_window"):
                c=deepcopy(good);pub=deepcopy(public)
                if label=="record":c[2][0]+=b"x"
                elif label=="raw_path":c[3]=c[3][32:]
                elif label=="proof":c[1]=c[1][:-1]
                elif label=="guard_or_rank":
                    inner=decode(c[1]);material=inner[-1];parts=(material[2] if len(material)==3 and material[0]==b"IPshare1" else material)[0]
                    old=parts[0][0][0]
                    old[1]+=1<<50
                    c[1]=encode(inner)
                else:pub[-1].append(qs[0])
                isolated(pub,[compress(c)[0]])
                negative.append([k,s,label])
    Q=occ;W=sum(w.values())
    H=-sum((n/Q)*log2(n/Q) for n in margin.values())
    I=H-entropy/Q;KL=sum((n/Q)*log2((n/Q)/(w[k]/W)) for k,n in margin.items())
    value=Q*(I+KL)
    require(isclose(value,sum_local,abs_tol=1e-7),"wrong aggregate historical distribution term")
    out=dict(case=case,full_payload_packets_reverified=checked,negative_input_checks=len(negative),negative_cases=negative,
             positive_name_incidences=Q,observed_query_cohorts=4,old_weight_sum=W,verified_files_sha256=artifacts,query_marginal_entropy_bits=H,
             batch_information_bits=I,query_to_update_marginal_KL_bits=KL,
             exact_sum_g_KL=sum_local,directory_Q_plus_information=Q+value,
             epochs=dict(source=data["epoch"],vindex=next(iter(vindex.values())).get("vindex_epoch",data["epoch"])))
    (folder/"audit.json").write_text(json.dumps(out,indent=2)+"\n")
    print(case,checked,len(negative),Q,I,KL,flush=True)


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
