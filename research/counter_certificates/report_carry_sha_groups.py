"""Collect verifiable physical sizes, anchors, synchronization and archive costs from the genuine source screen."""

from hashlib import sha256
import json
from pathlib import Path

from check_carry_sha_group_service import AREA,FREQUENCY
from packed_digit_runs import require
from checkpoint_buffer import compact_ref
from shared_manifest_source import TAG,_payload
from monotone_graph import Reader
from check_causal_cochange_origin import public
from ordered_catalog_cold_crossover import unpack


def run():
    all_cases={}
    for p in sorted(AREA.glob("*/scope.json")):
        folder=p.parent;report=json.loads((folder/"report.json").read_bytes());scope=json.loads(p.read_bytes())
        case="go" if folder.name.startswith("go") else "sabre"
        _,trust,_,_,_=public(case)
        tape=Reader((Path("tmp/large-original-source-2026-11-22")/case/str(report["dates"][-1])/"normalized").read_bytes())
        require(tape.take(8)==TAG,"not the original registered source tape")
        sizes=[];start=0
        for end in report["dates"]:
            m=_payload(tape,trust.policy,start,tape.number(4),tape.number(4))
            require(m.base+m.count==end,"registered raw calendar changed")
            sizes.append(12+sum(32+len(compact_ref(r)) for _,r in m.rows));start=end
        tape.done()
        require(sum(sizes)==scope["total_group_bytes"],"different original group tape")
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
                    original_blocks=sum((sizes[z[0]-1]+9+63)//64 for z in active)
                    raw=unpack(evidence);body_count=len(raw[4]);side_count=len(raw[-1])//32
                    joins=body_count+side_count-report["dates"][-1].bit_count()+sum(n.bit_count()-1 for n in report["dates"])
                    views[role][transport]=dict(bytes=len(evidence),dropped_full_blocks=sum(z[3] for z in active),
                             selected_original_rows=sum(z[1] for z in active),
                             structurally_confirmed_suffix_rows=sum(z[2] for z in active),
                             measured_group_SHA_blocks=original_blocks-sum(z[3] for z in active),
                             full_active_group_SHA_blocks=original_blocks,raw_RFC_joins_before_operator_link=joins,
                             returned_source_leaf_hashes=body_count,raw_side_words=side_count)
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
