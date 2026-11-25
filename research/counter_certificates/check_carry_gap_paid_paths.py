"""Execute selected contact plans successively from an actually empty per-log raw cache."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_carry_gap_frontier import material
from check_carry_gap_ownership import adapt
from check_carry_gap_restore import Case,fresh,transport
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def path_run(d,plan):
    held=d.holds[0]
    owned=[]
    i=0
    actual=upload=0
    all_answers=[]
    for j,mode,raw_epoch in zip(plan["contacts"],plan["modes"],plan["raw_epochs"],strict=True):
        name,_,declared=mode.partition("@")
        k=int(declared) if declared else 0
        require(len(owned)>=d.dates[k],"previous contact did not deliver this purported raw prefix")
        folder=d.out/f"{i}-{j}"
        req=decode((folder/"request").read_bytes())
        require(req[0]==held,"client never acquired that held token")
        public=[*req,k]
        if name in ("raw_full","raw_full_registered"):
            role="raw_registered" if name=="raw_full_registered" else "raw_only"
            wire=(d.out/f"0-{j}"/(role+".wire")).read_bytes()
        elif name in ("raw_only","raw_registered"):
            role="enrolled" if name=="raw_registered" else "canonical"
            wire=(d.out/f"{k}-{j}"/("cached-"+role+".wire")).read_bytes()
        else:
            original=(folder/(name+".wire")).read_bytes()
            used={p for ps in d.outputs(req[2]) for p in ps}
            trimmed=transport(adapt(d,i,j,k,material(original),used)) if k else original
            wire=min((original,trimmed),key=len)
        with TemporaryDirectory() as tmp:
            cache=Path(tmp)/"previously_received_raw"
            cache.write_bytes(encode(owned[:d.dates[k]]))
            # Only raw records obtained from earlier successfully verified packets enter this cache.
            cfg=[*d.cfg,str(cache),k]
            (checked,delivered),_=fresh(cfg,public,wire,deliver=True)
        require(checked[:4]==[d.holds[j],d.states[j],d.pins[i:j],d.answer_digest(req[2])],
                "different real contact response")
        gold=[[[p,d.rows[p]] for p in ps] for ps in d.outputs(req[2])]
        require(delivered["answers"]==gold,"different actual original response bytes")
        if "raw_prefix" in delivered:
            owned=delivered["raw_prefix"][:d.dates[raw_epoch]]
        else:
            obtained={p:b for row in delivered["answers"] for p,b in row}
            while len(owned)<d.dates[raw_epoch]:
                require(len(owned) in obtained,"tried to retain an undelivered raw record")
                owned.append(obtained[len(owned)])
        require(len(owned)==d.dates[raw_epoch],"different paid frontier")
        all_answers.extend(delivered["answers"])
        held,i=checked[0],j
        actual+=len(wire);upload+=len(encode(public))
    require(actual==plan["cost"] and i==len(d.steps),"different acquired traffic")
    return dict(download=actual,upload=upload,protected_answer_digest=sha256(encode(all_answers)).hexdigest(),
                actually_retained_rows=len(owned),actually_retained_file_bytes=len(encode(owned)))


def run(case):
    d=Case(case)
    try:
        owned=json.loads((d.out/"owned.json").read_bytes())
        results={}
        for name in ("immediate","delay1","delay2","terminal","discrete"):
            results[name]={}
            for role in ("canonical","registered"):
                results[name][role]=path_run(d,owned["deadline_plans"][name][role])
        (d.out/"paid-paths.json").write_text(json.dumps(results,indent=2)+"\n")
        print(d.name,[(k,z["registered"]["download"],z["canonical"]["download"]) for k,z in results.items()],flush=True)
    finally:d.raw.close()


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
