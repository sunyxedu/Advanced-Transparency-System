"""Verify the common scopes and generate a local research figure and numerical tables from measured files."""

import json
from pathlib import Path

from check_vindex_lifetime_cache import AREA
from packed_digit_runs import require


PAPER=Path("papers/2026-11-25-historical-proof-storage")
CASES=(("sabre","Sabre"),("argon","Argon"),("go49152","Go 49k"),("go","Go 262k"))


def read(path):
    return json.loads(path.read_bytes())


def run():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    PAPER.mkdir(parents=True,exist_ok=True)
    summary={}
    disk=[]
    plot,axes=plt.subplots(1,2,figsize=(10.2,3.8),layout="constrained")
    scatter,panels=plt.subplots(2,2,figsize=(9.4,5.8),layout="constrained")
    palette=("#227b72","#b8542e","#4b69a0","#776395")
    symbols={"priced":("Chosen words","#227b72","o"),"priced-snapshots":("Whole snapshots","#b8542e","s"),
             "onehash":("One hash per word","#a57e1f","D"),"internal":("All internal","#4b69a0","^"),
             "full":("Original full","#776395","P")}
    for rank,(case,label) in enumerate(CASES):
        path=AREA/case
        full=read(path/"whole"/"frontier.json")
        timed=read(path/"whole"/"priced-service.json")
        source=read(path/"whole"/"source-authority.json")
        profile=read(path/"whole"/"priced-queries.json")
        curve=read(path/"all-budgets.json")
        point=read(path/"query-refinement.json")
        one=read(path/"whole"/"onehash-service.json")["arms"]["quarter-onehash"]
        augmentation=read(path/"whole"/"onehash.json")["profiles"]["quarter"]
        paired=read(path/"whole"/"mixed-onehash-timing.json")
        causal=read(path/"whole"/"causal.json")
        raw_levels=read(path/"whole"/"causal-raw-levels.json")
        batch=read(Path("tmp/raw-rfc-same-head-batches-2026-11-25")/case/"report.json")
        arms=timed["arms"]
        a,b,c,d=(arms[name] for name in ("quarter-priced","quarter-priced-snapshots","quarter-internal","full-original"))
        require(a["wire_sha256"]==b["wire_sha256"]==c["wire_sha256"]==d["wire_sha256"] and
                full["records"]==source["records"] and full["external_signed_size"]==source["signed_size"] and
                len({v["requests"] for v in arms.values()})==1,"mismatched physical source or questions")
        require(one["wire_sha256"]==a["wire_sha256"] and causal["profiles"]["quarter"]["paid"]==profile["profiles"]["quarter"]["paid"]
                and paired["rounds"]>=5,"different source for one-hop, causal or timed controls")
        require(raw_levels["records"]==batch["raw_records"]==source["records"] and
                raw_levels["true_signed_size"]==batch["external_signed_size"]==source["signed_size"],
                "causal chronological and compact-batch tests used different signed sources")
        require(profile["profiles"]["quarter"]["paid"]<=augmentation["global_lower"]<=augmentation["paid"]
                and augmentation["base_paid"]+augmentation["sigma_lower"]<=augmentation["paid"],
                "confused conditional and unrestricted one-hop lower bounds")
        require(full["profiles"]["quarter"]["digest_words"]==profile["profiles"]["quarter"]["paid"] and
                full["profiles"]["quarter"]["snap_words"]==profile["profiles"]["quarter"]["snapshot_priced"]["paid"],
                "different theoretical/physical archive objective")
        upper=point["feasible"]
        lower=max(point["flow_certified_lower"],point["partition_lower"])
        summary[case]=dict(records=source["records"],dates=source["cuts"],raw_signed_size=source["signed_size"],
                           original_cold_source_bytes=source["input_wire_with_registered_mapper"],
                           cold_wall=source["wall"],mapper_install=source["mapper_bytes"],full=full["profiles"]["quarter"]["digest_words"],
                           whole_snapshot=full["profiles"]["quarter"]["snap_words"],queries=a["requests"],
                           raw_map_post_original_bytes=d["bytes"],paid_bytes=a["bytes"],snapshot_bytes=b["bytes"],internal_bytes=c["bytes"],
                           mixed_hashes=[v["sums"]["hash_calls"] for v in (a,b,c,d)],
                           cpu=[v["sums"]["cpu"] for v in (a,b,c,d)],wire=a["wire_sha256"],
                           point_lower=lower,point_upper=upper,point_pairs=point["point_pairs"],curve_budgets=curve["integer_budgets"],
                           curve_segments=curve["segments"],onehash_paid=augmentation["paid"],onehash_bytes=one["bytes"],
                           onehash_extra_sha=one["sums"]["hash_calls"],onehash_conditional_lower=augmentation["sigma_lower"],
                           onehash_augmentation=augmentation["sigma"],onehash_global_lower=augmentation["global_lower"],
                           causal_uniform_cpu=causal["verified_uniform_track_cpu"],
                           paired_requests=paired["requests"],paired_cpu={k:v["median_cpu"] for k,v in paired["methods"].items()},
                           causal_raw_words=raw_levels["aux_words"],causal_raw_bytes=raw_levels["complete_raw_bytes"],
                           original_raw_archive_bytes=raw_levels["original_all_perfect_bytes"],raw_worst=raw_levels["proof_worst"]["hashes"])
        edges=[]
        for seg in curve["witnesses"]:
            for budget in (seg["first"],seg["last"]):
                edges.append((budget/max(1,curve["integer_budgets"]-1),
                              (seg["union"]-budget*len(seg["dates"]))/curve["distinct_candidate_digests"]))
        axes[0].plot(*zip(*edges),color=palette[rank],label=label,linewidth=2)
        disk.append([v["bytes"]/(1024**2) for v in (a,b,c,d)])
        panel=panels.flat[rank]
        for method,arm in (("full",d),("internal",c),("onehash",one),("priced",a),("priced-snapshots",b)):
            title,color,shape=symbols[method]
            ratio=paired["methods"][method]["median_cpu"]/paired["methods"]["full"]["median_cpu"]
            panel.scatter(100*arm["bytes"]/d["bytes"],ratio,s=51,c=color,marker=shape,label=title,zorder=3)
        panel.set_yscale("log")
        panel.set_title(label)
        panel.set_xlabel("Archive bytes (% of original)")
        panel.set_ylabel("Generation CPU / original")
        panel.spines[["top","right"]].set_visible(False)
        panel.grid(axis="y",alpha=.3)
    axes[0].set(xlabel="Allowed fresh hashes / maximum live words",ylabel="Retained / all distinct directory words",
                xlim=(0,1),ylim=(0,1.025),title="Exact directory recovery frontiers")
    axes[0].legend(frameon=False,fontsize=8)
    width=.18
    for j,(method,color) in enumerate(zip(("Chosen words","Whole snapshots","All internal","Original full"),palette)):
        axes[1].bar([i+(j-1.5)*width for i in range(len(CASES))],[v[j] for v in disk],width=width,color=color,label=method)
    axes[1].set_xticks(range(len(CASES)),[label for _,label in CASES])
    axes[1].set(ylabel="Raw and searchable archive (MiB)",title="Matched three-role archives")
    axes[1].legend(frameon=False,fontsize=8)
    for ax in axes:
        ax.spines[["top","right"]].set_visible(False)
        ax.grid(axis="y",color="#d9d9d9",linewidth=.5)
        ax.set_axisbelow(True)
    plot.savefig(PAPER/"frontiers.pdf",bbox_inches="tight")
    plot.savefig(AREA/"frontiers.png",dpi=180,bbox_inches="tight")
    plt.close(plot)
    handles,labels=panels.flat[-1].get_legend_handles_labels()
    scatter.legend(handles,labels,loc="outside lower center",ncols=5,frameon=False,fontsize=8)
    scatter.savefig(PAPER/"serving-tradeoffs.pdf",bbox_inches="tight")
    scatter.savefig(AREA/"serving-tradeoffs.png",dpi=160,bbox_inches="tight")
    plt.close(scatter)
    (AREA/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    def table(fields):
        return "\n".join(" & ".join([label,*[format(summary[c][f],",") for f in fields]])+r" \\" for c,label in CASES)+"\n"
    def write_table(name,layout,header,body):
        (PAPER/name).write_text(r"\begin{tabular}{"+layout+r"}\toprule"+"\n"+header+r"\\\midrule"+"\n"+
                                body+r"\bottomrule\end{tabular}"+"\n")
    write_table("words.tex","lrrrr","Source & Records & Cuts & Optimal words & Best whole snapshots",
                table(("records","dates","full","whole_snapshot")))
    write_table("sizes.tex","lrrrr","Source & Chosen words & Whole snapshots & All internal & Full original",
                table(("paid_bytes","snapshot_bytes","internal_bytes","raw_map_post_original_bytes")))
    prices="\n".join(" & ".join([label,str(summary[c]["queries"]),
                 *(format(v,",") for v in summary[c]["mixed_hashes"])])+r" \\" for c,label in CASES)+"\n"
    write_table("costs.tex","lrrrrr","Source & Requests & Chosen words & Snapshots & All internal & Full original",prices)
    timing="\n".join(" & ".join([label,str(summary[c]["paired_requests"]),
             *(format(summary[c]["paired_cpu"][m],".3f") for m in ("priced","priced-snapshots","onehash","internal","full"))])+
             r" \\" for c,label in CASES)+"\n"
    write_table("timing.tex","lrrrrrr","Source & Requests & Chosen & Snapshots & One hash & Internal & Full",timing)
    print([(c,summary[c]["paid_bytes"],summary[c]["snapshot_bytes"],summary[c]["internal_bytes"]) for c,_ in CASES])


if __name__=="__main__":
    run()
