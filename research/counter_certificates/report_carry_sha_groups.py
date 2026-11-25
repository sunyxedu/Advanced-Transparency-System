"""Collect verifiable physical sizes, anchors, synchronization and archive costs from the genuine source screen."""

from hashlib import sha256
import json
from pathlib import Path

from check_carry_sha_group_service import AREA,FREQUENCY
from packed_digit_runs import require


def run():
    all_cases={}
    for p in sorted(AREA.glob("*/scope.json")):
        folder=p.parent;report=json.loads((folder/"report.json").read_bytes());scope=json.loads(p.read_bytes())
        singles={}
        for c in report["cohorts"]:
            views={}
            for role,v in c["profiles"].items():
                views[role]={}
                for transport in ("whole","separate"):
                    evidence=(folder/c["name"]/(role+"-"+transport+".wire")).read_bytes()
                    checked=v[transport]
                    require(sha256(evidence).hexdigest()==checked["wire_sha256"] and len(evidence)==checked["bytes"],
                            "changed checked single-query packet")
                    active=[z for z in checked["stats"] if z[1]]
                    views[role][transport]=dict(bytes=len(evidence),dropped_full_blocks=sum(z[3] for z in active),
                             selected_original_rows=sum(z[1] for z in active),
                             structurally_confirmed_suffix_rows=sum(z[2] for z in active))
            singles[c["name"]]=dict(source=views,controls=c["controls"],result_sha256=c["answer_sha256"])
        source=folder.name
        fq=FREQUENCY/source/"proof.json"
        proof=json.loads(fq.read_bytes()) if fq.exists() else None
        all_cases[source]=dict(frozen_questions_sha256=sha256((folder/"cohorts").read_bytes()).hexdigest(),
            true_parent_sha256=report["parent_sha256"],source_image=report["original_CARRY"],primary=singles,
            supplemental=scope["additional"],source_catalogue_bytes=scope["total_group_bytes"],
            source_row_boundary_state_words=scope["total_possible_boundary_cache_words"],
            genuine_after_last_control=scope["genuine_after_all_names_stats"],original_groups=scope["source_group_counts"],
            resumed_control_rejections=scope["rejected"],real_FQ_proof=proof)
    require(set(all_cases)=={"go144","sabre464"},"incomplete real comparison")
    (AREA/"summary.json").write_text(json.dumps(all_cases,indent=2)+"\n")
    print("complete principal trials",sum(len(t["primary"]) for t in all_cases.values()))


if __name__=="__main__":run()
