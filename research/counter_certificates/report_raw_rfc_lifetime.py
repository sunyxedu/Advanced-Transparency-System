"""Collect genuine all-date raw archive, computation, context and original proof comparison results."""

from hashlib import sha256
from pathlib import Path
import json

from check_raw_rfc_lifetime_service import AREA
from packed_digit_runs import require


def run():
    result={}
    for path in sorted(AREA.glob("*/report.json")):
        folder=path.parent;main=json.loads(path.read_bytes())
        arithmetic=json.loads((folder/"arithmetic.json").read_bytes())
        ties=json.loads((folder/"query-ties.json").read_bytes())
        every=json.loads((folder/"all-query-prices.json").read_bytes())
        sparse=json.loads((folder/"n-over-log-n.json").read_bytes())
        require(main["external"]["standalone_context_bytes"]==(folder/"original-calendar.cbor").stat().st_size,
                "different signed package length")
        for label,data in sparse["candidates"].items():
            require(data["file_bytes"]==(folder/("scaled-"+label+".cache")).stat().st_size,"different encoded raw cache")
        require(sparse["target"]==sparse["native_parent_and_calendar"]["lower"] and
                sparse["candidates"]["exact"]["selected_words"]==sparse["target"],"missing exact original-date lower")
        result[folder.name]=dict(records=main["raw_count"],epochs=main["epochs"],perfect=main["perfect_coordinates"],
            nonperfect=main["nonperfect_coordinates"],genuine_external=main["external"],raw_files=main["raw_file_bytes"],
            context_sha256=sha256((folder/"original-calendar.cbor").read_bytes()).hexdigest(),
            original_full_perfect_bytes=main["stock_all_perfect"]["directory_file_bytes"],
            original_full_bytes_including_source=main["stock_all_perfect"]["with_raw_and_authenticated_calendar"],
            direct_siblings={k:dict(bytes=ties[k]["file_bytes"],words=ties[k]["selected_words"])
                             for k in ("eighth","all-interiors","all-leaf-budget")},
            maxima={pol:{metric:[z["inclusion_max"],z["consistency_max"]] for metric,z in facts.items()} for pol,facts in every.items()},
            exact_sparse_tier=dict(target=sparse["target"],width=sparse["width"],snapshot_cap=sparse["required_snapshot_budget"],
                candidates={k:{field:v[field] for field in ("selected_words","file_bytes","full_snapshots_max",
                    "respects_exact_snapshot_cap","total_bytes_including_actual_original_raw","all_queries")}
                    for k,v in sparse["candidates"].items()}),
            actual_normal_proof_counts={k:v["requests"] for k,v in main["stock_all_perfect"]["normal_entry_points"].items()},
            exact_calendar_certificates={k:{"words":v["saved_words"],"dates":v["original_epoch_certificate"]}
                                        for k,v in main["plans"].items() if "saved_words" in v})
    require(len(result)==4,"missing original raw source")
    combined=dict(sources=result,exhaustive=json.loads((AREA/"finite.json").read_bytes()),
                  additional_repeated_and_all_query_checks=json.loads((AREA/"general-laws.json").read_bytes()))
    (AREA/"summary.json").write_text(json.dumps(combined,indent=2)+"\n")
    return result


if __name__=="__main__":print(list(run()))
