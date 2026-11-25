"""Produce and verify a storage certificate at a predetermined quota on a signed historical log."""

import argparse
from fractions import Fraction
from hashlib import sha256
import os
from time import process_time

from bench_native_block_price import OUT, all_positions, problem
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from ct_cold_disclosure import TreeHash
from native_block_budget_certificate import hard
from native_consistency_cache import enumerate_consistency
from packed_digit_runs import require
from raw_priced_runs import Store, write
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


def measure(case, core, guard_factor):
    os.sched_setaffinity(0, {core})
    dates, rows, raw, origin_size, _, plan, _, jobs, normalizers, pins, _, graph_cpu, eligible, causal, scale, _ = problem(case, False, True)
    quota = 7 * len(causal) // 8
    guard = {
        node for node in eligible if guard_factor and
        plan.span_size(node) >= guard_factor * (plan._first[node] + plan.span_size(node) + 1).bit_length()
    }
    started = process_time()
    cost, selected, lower, stats = hard(jobs, quota - len(guard), pins | guard)
    selection_cpu = process_time() - started
    selected = selected | guard
    compiled, pairs = enumerate_consistency(plan, jobs.denominator, normalizers)
    direct, peak, epoch, position = all_positions(jobs, selected | pins, plan, compiled)
    require(direct == cost and len(selected) <= quota and lower <= cost,
            "restoring the original native operands contradicts the claimed bounds")
    if lower == cost and cost and stats.get("price_num", 0):
        require(len(selected) == quota, "a positive supporting price requires spending the optimal quota")

    folder = OUT / case / f"hard-quota-guard-{guard_factor}"
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / "words.cache"
    layout = write(file, plan, selected)
    store = Store(RAW / case, file, dates, plan.roots)
    try:
        cut = store.cut(epoch)
        path = inclusion_path(cut, position)
        verify_inclusion(dates[epoch], position, TreeHash.leaf(rows[position]), cut.root, path)
        require(path == inclusion_path(raw.at(dates[epoch]), position) and
                store.work["join_hashes"] + store.work["leaf_hashes"] == peak,
                "the saved bytes fail to attain the original maximum")
        for index, end in enumerate(dates):
            old = dates[index // 2] if index else 0
            store.reset()
            branch = consistency_path(store.cut(index), old)
            verify_consistency(old, end, raw.at(old).root, plan.roots[index], branch)
            require(branch == consistency_path(raw.at(end), old), "old signed-prefix proof changed")
    finally:
        store.close()

    certificate = dict(
        case=case, leaves=len(rows), original_signature_size=origin_size, epochs=len(dates),
        quota=quota, selected=len(selected), original_causal=len(causal), guard_factor=guard_factor,
        guard_words=len(guard), paid_root_table_words=len(pins), all_size_pairs=pairs,
        attained=lower == cost, expected_fresh=cost / scale, lower_expected=float(lower / scale),
        scale=str(scale), cost=str(cost), lower=str(lower), dual_gap=str(Fraction(cost - lower)),
        all_position_worst=peak, worst_query=[dates[epoch], position],
        saved_word_file_sha256=sha256(file.read_bytes()).hexdigest(), layout=layout,
        graph_cpu=graph_cpu, selection_cpu=selection_cpu, search=stats,
    )
    save_report(folder / "certificate.json", certificate)
    print(case, guard_factor, len(selected), quota, certificate["attained"],
          round(cost / scale, 6), round(float(lower / scale), 6), round(selection_cpu, 2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case")
    parser.add_argument("--core", type=int, required=True)
    parser.add_argument("--guard-factor", type=int, default=0)
    args = parser.parse_args()
    measure(args.case, args.core, args.guard_factor)
