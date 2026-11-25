"""Collect the matched on-disk native cost, actual named bytes and verifier work."""

import argparse
import json
from statistics import median

from stage_backward_radix_native import AREA


CASES=("go49152","sabre","argon","go")


def aggregate():
    reports={}
    for case in CASES:
        path=AREA/case
        first=json.loads((path/"timing.json").read_text())
        second=json.loads((path/"pointonly-timing.json").read_text())
        source=json.loads((path/"manifest.json").read_text())
        stored=json.loads((path/"vpoint-files.json").read_text())
        for k in ("native_binary_sha256","old_binary_sha256","core","rounds","inputs","compiler","openssl"):
            assert first[k]==second[k],(case,k)
        assert first["original_queries"]==second["original_queries"]==source["queries"]
        assert len(first["negative_controls"])==3 and len(second["checked_read_only_inputs"])==2
        def arm(run,kind):
            row=run["measured"][kind]
            groups=row["groups"]["all"]
            return dict(mean_cpu_us=groups["cpu_ns"]["mean"]/1000, p95_cpu_us=groups["cpu_ns"]["p95"]/1000,
                        fresh_sha=groups["fresh_sha"]["mean"],sha_blocks=groups["sha_blocks"]["mean"],
                        native_bytes=groups["proof_bytes"]["mean"], archive_bytes=sum(v for v in row["files"].values() if isinstance(v,int)),
                        prepared_bytes=median(i["decoded_navigation"] for i in row["resources"]),
                        reserved_scratch_bytes=median(i["scratch"] for i in row["resources"]))
        named=arm(second,"wavelet-self-lean-point")
        old=arm(second,"vpoint-budget-hot")
        assert named["archive_bytes"]==stored["comparison_budget"] and old["archive_bytes"]==stored["matched_original_point_archive"]
        assert 0<=named["archive_bytes"]-old["archive_bytes"]<32
        strong=arm(second,"vpoint-full-hot")
        verify_prior=arm(first,"verify-vindex")
        verify_new=arm(first,"verify-point")
        expected_value=32*source["hits"]/source["queries"]
        reports[case]=dict(raw_records=source["raw_count"],epochs=len(source["epochs"]),queries=source["queries"],
            hits=source["hits"],misses=source["misses"],source_signed_size=source["signed_size"],
            native_binary=first["native_binary_sha256"],rounds=first["rounds"],core=first["core"],
            old_payload_bytes=verify_prior["native_bytes"]+expected_value,
            new_canonical_point_bytes=verify_new["native_bytes"],old_held_proof_value_bytes=expected_value,
            new_lean=named,old_matched_hot=old,old_matched_compact=arm(second,"vpoint-budget"),
            old_full_point=strong,new_full_point=arm(second,"full-point"),
            old_verifier=verify_prior,new_verifier=verify_new,
            maximum_omitted_native_subtree_leaves=stored["largest_omitted_subtree_leaves"],
            raw_path_copy=arm(second,"raw-vindex"),semantic_statement_sha256=source["semantic_sha256"])
    return reports


def chart(reports):
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot as plt
    from matplotlib.lines import Line2D
    plt.rcParams.update({"font.size":9,"axes.spines.top":False,"axes.spines.right":False})
    fig,axes=plt.subplots(2,2,figsize=(9,6.5),layout="constrained")
    displays={"go49152":"Go · 49,152 records","sabre":"Sabre · 8,192 records",
              "argon":"Argon · 24,576 records","go":"Go · 262,144 records"}
    forms=[("old_full_point","s","#286481"),("old_matched_hot","o","#286481"),
           ("old_matched_compact","^","#286481"),("new_full_point","s","#ad551b"),("new_lean","o","#ad551b")]
    for ax,(case,data) in zip(axes.flat,reports.items(),strict=True):
        for name,marker,color in forms:
            p=data[name]
            ax.scatter(p["archive_bytes"]/1048576,p["mean_cpu_us"],s=50,marker=marker,edgecolors=color,
                       facecolors="none" if name=="old_matched_compact" else color)
        ax.set_title(displays[case],loc="left")
        ax.set_yscale("log")
        ax.grid(axis="y",which="major",linewidth=.4,alpha=.35)
        ax.set_xlabel("Retained point archive (MiB)")
        ax.set_ylabel("Producer CPU per query (µs)")
    handles=[Line2D([],[],marker=m,linestyle="",color=c,label=l,markersize=6,
                    markerfacecolor="none" if m=="^" else c)
             for m,c,l in [("s","#286481","VIndex, full"),("o","#286481","VIndex, matched bytes, expanded"),
                ("^","#286481","VIndex, matched bytes, compact"),("s","#ad551b","Radix, full"),
                ("o","#ad551b","Radix, lean wavelet")]]
    fig.legend(handles=handles,ncol=3,loc="outside upper center",frameon=False)
    for ext in ("png","pdf"):
        fig.savefig(AREA/("named-point-archives."+ext),dpi=180)
    plt.close(fig)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--plot",action="store_true")
    args=p.parse_args()
    reports=aggregate()
    (AREA/"matched-summary.json").write_text(json.dumps(reports,indent=2)+"\n")
    if args.plot:
        chart(reports)
    for case,r in reports.items():
        print(case,r["queries"],r["new_lean"]["archive_bytes"],r["old_matched_hot"]["archive_bytes"],
              *[round(r[m]["mean_cpu_us"],2) for m in ("new_lean","old_matched_compact","old_matched_hot","new_verifier","old_verifier")])
