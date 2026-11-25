"""Check ordinary-coordinate identities, physical budgets and the real dense/sparse batch results."""

from hashlib import sha256
from pathlib import Path
import json

from check_raw_rfc_audit_batch import AREA,FORMS
from packed_digit_runs import require


def report():
    combined={}
    for folder in sorted(p.parent for p in AREA.glob("*/report.json")):
        data=json.loads((folder/"report.json").read_bytes())
        secure=json.loads((folder/"detached.json").read_bytes())
        rows={}
        for key,entry in data["panels"].items():
            wires=entry["native_formats"];r=entry["r"];f=wires["compact"]["proof_words"]
            require(wires["coordinates"]["proof_words"]==f+2*(r-1) and
                    wires["compact"]["native_verifier_join_hashes"]==r+f-1,"wrong native contour accounting")
            if key=="older-sparse":
                for mode in FORMS:
                    require(wires[mode]["wire_sha256"]==sha256((folder/(mode+".wire")).read_bytes()).hexdigest(),
                            "different actual detached response")
            for scheme,forms in entry["prices"].items():
                for mode,obs in forms.items():
                    cost=obs["measured_work"];bound=cost["affected_leaf_bound"]-(r if mode=="compact" else 0)
                    require(cost["fresh_leaf_hashes"]<=bound and
                            cost["total_fresh_hashes"]<=2*bound+entry["size"].bit_count()-1,
                            "wrong actual affected-subtree bound")
            rows[key]=dict(date=entry["size"],r=r,source_bytes=entry["body_bytes"],formats={m:dict(
                proof_words=wires[m]["proof_words"],wire_bytes=wires[m]["raw_and_proof_wire_bytes"],
                zstd3=wires[m]["zstd3_bytes"],proof_sha256=wires[m]["proof_sha256"]) for m in FORMS},
                prices={s:{m:dict(fresh=c["measured_work"]["total_fresh_hashes"],sha_blocks=c["measured_work"]["sha256_blocks"],
                    native_leaf_bytes=c["measured_work"]["extra_leaf_payload_bytes"],cpu_ns=c["median_including_output_cpu_ns"])
                    for m,c in col.items()} for s,col in entry["prices"].items()})
        combined[data["case"]]=dict(signed=data["external_signed_size"],context_bytes=data["independently_verified_calendar_bytes"],
                            index_file_bytes=data["file_bytes"],snapshot_cap=data["snapshot_cap"],
                            supplies_cap=data["storage_constraints"],native_originals=secure,panels=rows)
    require(len(combined)==4,"incomplete original raw source comparison")
    final=dict(exhaustive_form_checks=int((AREA/"finite.log").read_text()),sources=combined)
    (AREA/"summary.json").write_text(json.dumps(final,indent=2)+"\n")
    print(len(combined),final["exhaustive_form_checks"])


if __name__=="__main__":report()
