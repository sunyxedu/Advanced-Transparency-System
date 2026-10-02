"""Check matched raw backends, proofs, certificates, wire syntax and replay primitives; no performance claim."""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    command = [str(binary / "cargo"), "test", "--offline", "--manifest-path", str(here / "Cargo.toml"), "--target-dir", str(target)]
    result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="")
    raw = target.parent / "counter-tests.log"
    raw.write_text(result.stdout)
    summaries = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", result.stdout)
    sources = sorted([here / "Cargo.toml", here / "Cargo.lock", here / "check.py", *here.joinpath("src").glob("*.rs")])
    dependency = repo / "research/grouped_catalog/native"
    dependency_sources = sorted([dependency / "Cargo.toml", dependency / "Cargo.lock", *dependency.joinpath("src").rglob("*.rs")])
    evidence = {"kind": "counter-group-raw-projection-and-native-audit-certificate-correctness",
                "scope": "counter rank proofs, resumable complete interval construction with exact step counts and per-stage pauses including atomic birth-reference copies, finite universal-hash algebra, linear group reconstruction, compressed exact-key directory with inline first positions, lazy segmented tails and stable posting IDs, source-closure interval slot reservation, birth certificates, original prefix queries, source inclusion, chronological extension, non-enumerating latest and suffix absence, cached peak-fold checkpoints, index hash-call ledger, streaming semantic replay plus an independent source oracle, complete synchronous compact digest archive under a separate profile, forced collisions, malformed/tampered proofs, interrupted append rejection and native overflow limits",
                "checkpoint_format": "context-bound left peak fold with separately bound count; ats-counter/checkpoint/v2; separately bound deferred profile with original-count cover verification and shared-prefix fold caching",
                "small_historical_query_cases": 8020,
                "historical_extension_cases": 8515,
                "historical_source_inclusion_cases": 8385,
                "latest_cases": 576,
                "suffix_absence_cases": 2016,
                "raw_projection_cases": {"historical_queries": 2376, "latest_queries": 2376,
                    "source_threshold_absence": 9504, "source_inclusions": 1170,
                    "paired_extensions": 1188, "event_codec_bindings": 2940,
                    "reference_replayed_source_records": 390, "scheduled_replica_replayed_source_records": 390},
                "source_adapter": "exact raw bytes, deterministic pinned generic mapper, zero-label marker events, sorted unique label incidences, original raw-boundary checkpoints, independently scanned fixtures and recursive RFC source roots; both raw-byte hash passes explicitly charged",
                "authentication": "ML-DSA-44 source statement plus exact distinct sorted quorum of full raw replay attestations under a pinned source/profile/roster/fault policy; separate domains for legacy ProjectionArchive and matched Compact/Persistent raw backends; current-boundary in-memory signing only; no RFC STH or restart protection",
                "audit_construction": "full-state sessions independently ingest raw bytes and actual seeds into their own complete archive; explicit current-only Persistent and Compact sessions keep current map/frontiers or live runs/jobs/recent roots plus source frontiers; no raw bytes retained; separate source-only oracles remain necessary",
                "audit_cost_checks": "per-record interval-step bounds, separately charged release-transcript scans and raw hashing, identical producer/auditor index capacities at matching prefixes, no retained raw records, and changed deferred seeds rejected at the first affected ready boundary",
                "persistent_map_comparison_primitive": "established path copying in a compressed radix map with per-key hash-chain heads, count and latest record; fixed digest-event representation, original-prefix extraction without current-length searches, inline first posting, lazy segmented tails, explicit copied-node/hash/capacity accounting; chronology supplied by PersistentHistoryArchive; matched raw adapter, own-state auditor and new-domain certification integrated",
                "persistent_map_leaf_indirection": "persistent leaves derive key and latest-record digests from the immutable Event at their own last position; retained leaf fields are count/head/last-position/hash/postings-index; original roots and proof syntax unchanged; one extra terminal source read per nonempty append or query explicitly charged, in addition to emitted-history source reads",
                "witnessed_map_transition": "additional root-only comparison primitive; ordinary previous-root MapProof authenticates the exact old terminal and siblings, then a shared suffix/prefix fold derives one specified append; no map storage or secret fingerprint; old map state must be semantically valid from genesis or prior audit; raw/signing composition not yet implemented",
                "witnessed_map_transition_cases": {"exhaustive_small_state_extensions": 5460,
                    "structured_source_only_root_extensions": 771, "deep_and_insertion_cut_extensions": 642,
                    "retained_old_transition_proofs": 771, "maximum_path_depth": 256,
                    "old_proof_mutations": 31, "old_endpoint_or_context_mutations": 8, "new_event_binding_checks": 4},
                "witnessed_map_transition_cost": "borrows ordinary lookup proof, no extra heap allocation; O(1) additional hashes/words of workspace; old proof storage and server generation charged separately; exact SHA-256 calls: empty 6, existing key 2h+5, nonempty new key h+c+7, with h old path depth and c insertion-cut ancestors; no complete-system capacity or performance claim",
                "persistent_map_cases": {"independent_sorted_root_rebuilds": 777,
                    "historical_queries": 1950, "latest_queries": 1950,
                    "suffix_absence_cases": 7800, "maximum_native_radix_depth": 256,
                    "hot_history_length": 4097},
                "persistent_archive_composition": "paired map and chronological commitments, ordinary event leaf/branch hashes, cached left-peak publication, no duplicate Event storage, original-count source/extension proofs, one-pass map-path verification, and explicit demonstration that consistency alone does not authenticate map semantics",
                "persistent_archive_cases": {"independent_chronological_root_rebuilds": 771,
                    "historical_queries": 3870, "latest_queries": 3870,
                    "suffix_absence_cases": 15480, "historical_extensions": 8515,
                    "historical_event_inclusions": 8385},
                "persistent_archive_hash_ledger": "6 + 8*L + D + C - popcount(L), for successful mapped-event construction/publication; excludes subsequent queries, raw/source work, signatures and allocator costs",
                "shared_chronology_primitive": "separate profile; single-key full groups share chronological roots, indexed headers remain opaque; original-count source and extension algebra, exact-key dense subgroup summaries, and explicit distinction between subgroup membership, ancestor completeness and raw semantic truth; integrated into eager and scheduled compact archives and the matched raw adapter/auditor/signers",
                "shared_chronology_cases": {"independent_byte_level_node_roots": 636,
                    "independent_original_checkpoints": 264, "source_inclusions": 8580,
                    "chronological_extensions": 8844, "dense_subgroup_certificates": 462},
                "wide_counter_primitive": "component with 1..256-bit authentication blocks, contiguous packed words, retained internal rank digests only, derived authenticated subtree lengths, exact SHA-256 input/compression accounting and detached select/counter verification; compact archives and their matched raw adapter use 256 bits; old ProjectionArchive retains its original format",
                "wide_counter_cases": {"independent_bit_vector_roots": 1988,
                    "select_openings": 12222, "counter_openings": 10234,
                    "retained_original_counter_proofs": 153, "explicit_word_select_fixtures": 262},
                "wide_counter_cost_ledger": "W leaves, W-1 retained internal nodes, 2W-1 hashes and 3W-2 SHA-256 compressions; packed words ceil(T/64); payload capacities exactly checked on this native target",
                "wide_counter_root_replay": "root-only primitive integrated into the current-only Compact auditor; owned input counters plus a midpoint-tree DFS stack and four-word leaf buffer; no full packed bit vector, internal proof-node array or historical query service; same root and hash inputs as WideCounterTree",
                "wide_counter_root_replay_cost": "exact r+4W service steps; one count read, marker write and index hash at most per step; 2W-1 hashes; ceil(log2 W)+1 frames; input capacity explicitly charged, count initialization and allocator/free latency separate",
                "wide_counter_root_replay_cases": {"paused_independent_bit_oracle_builds": 5964,
                    "widths": [1, 2, 7, 8, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256], "budgets": [1, 7, "all"],
                    "rejected_total_mismatch_cases": 108, "long_unary_blocks": 1025, "long_unary_stack_frames": 12},
                "wide_counter_root_replay_checks": "every zero-budget pause preserves state; no root before completion; exact root/rank/hash-byte/SHA-compression equality to independent bits and complete trees; exact step/work/stack/capacity bounds; invalid widths, declared-total mismatch and overflow fail closed; extra input capacity retained in accounting",
                "wide_counter_resumption": "owned input moved without scanning; incremental marker/total validation and packed-word initialization, internal-only tree with bounded traversal frames; exact r+P+4W+2 model steps, original roots and detached proofs preserved; allocation/free latency excluded",
                "wide_counter_resumption_cases": {"paused_builds": 768, "widths": [1, 7, 64, 65, 127, 128, 255, 256], "budgets": [1, 2, 7, "all"], "sticky_total_and_overflow_failures": True},
                "small_catalog_primitive": "distinct limit-bound context; full exact catalogs for 2..K keys with K in 2..4; typed group summaries and latest payloads bound in shared indexed chronology; full history reconstruction and small-birth-to-ancestor subgroup certificates; integrated compact storage, bounded scheduler and matched raw adapter/auditor; semantic audit remains essential",
                "small_catalog_cases": {"independent_source_catalog_roots": 752,
                    "exact_queries_and_histories": 5264, "original_end_boundary_interval_openings": 752,
                    "birth_to_ancestor_certificates": 1638},
                "small_catalog_checks": "independent profile/group/header/chronology bytes, seven key distributions including marker/key alternation and marker/fresh keys, exact latest-record binding without history enumeration, subgroup versus ancestor completeness, malformed catalogs and native limits, and a false catalog with valid source inclusion and extension rejected by source reconstruction",
                "compact_archive": "new density/limit/width-bound profile; shared typed chronology with Single, Pair, Small and Large forms; tagged niche-sized interval references, inline first postings, stable directory IDs, cached small headers, 256-bit counters, internal-only birth batches with latest payloads derived from immutable Events, every original checkpoint retained; eager and separately profile-bound bounded scheduled digest controllers share resumable interval jobs",
                "compact_archive_cases": {"independent_byte_level_node_roots": 7424,
                    "independent_original_checkpoints": 1188, "historical_queries": 9864,
                    "summary_queries": 9504, "latest_queries": 9864, "suffix_absence_cases": 38016,
                    "source_inclusions": 3366, "chronological_extensions": 3570,
                    "forced_collision_query_cases": 108, "query_and_birth_variants": 12,
                    "rejected_mutation_types": 16, "hot_history_length": 4097},
                "compact_archive_cost_ledger": "L + G + P + 2*S + 2*H + C + B + 2*L + 2 construction hash calls, where G is group joins, P pair nodes, S small nodes, H large nodes, C wide-counter hashes and B birth-batch hashes; excludes three caller context hashes, query reconstruction, raw/source work, seed generation, signatures and allocation",
                "compact_archive_checks": "independent source-scanning profile/group/catalog/batch/header/chronology encodings, explicit boolean-vector counter oracle, nine key distributions, original-prefix stability after future appends, bounded original-prefix position and batch searches, cached labels keep source/extension generation free of catalog reconstruction, source-read and all construction hash/SHA-compression ledgers, all-collision fallback, history versus summary modes, remote birth payload/path tampering, and false counters with valid source/extension algebra rejected by semantic reconstruction",
                "compact_arbitrary_root_binding_counterexamples": {"profiles": [[3, 2], [4, 4]],
                    "false_checkpoints": 4, "zero_versus_split_history_pairs": 2,
                    "different_singleton_group_history_pairs": 2, "genuine_source_inclusions": 4,
                    "scope": "same unaudited checkpoint and key accept different complete histories, latest and suffix answers; positive ambiguity uses the same Group variant; independent source replay disagrees with all four roots; does not violate the certified API's full-semantic-audit premise"},
                "compact_interval_resumption": "complete staged merge, child-order/geometry/total validation, O(K) seed-classification preview over fixed child inputs, bucket initialization, wide counter construction, internal-only birth batch construction and node commitment; eager archive uses these jobs without changing its roots or proof syntax; every successful interval uses at most 64*m service steps, constructor preview and final pool/descriptor work separately charged",
                "compact_interval_resumption_cases": {"source_oracle_matched_paused_jobs": 5103,
                    "density_and_small_limit_profiles": [[3, 2], [4, 4], [16, 2]],
                    "budgets": [1, 7, "all"], "node_forms": 4, "service_stages": 18,
                    "future_append_interleavings": 9, "malformed_child_variants": 6},
                "compact_interval_exact_steps": "Single d+2; Pair d+3; Small 2*d+5; Large 2*d+2*r+P+4*W+13+max(0,4*g-3), where g is midpoint group joins, P=ceil((m+r+1)/64) and W=ceil((m+r+1)/256); at most one index hash per service step, native allocation counts and largest single-job live capacity separately charged",
                "compact_root_interval_replay": "inline-key/group/latest-record builder over already trusted child summaries; no Events archive, postings directory, packed counter array, counter proof nodes or birth proof nodes; root-only counter and batch traversal; used by the current-state Compact controller and raw replay",
                "compact_root_interval_cost": "Single d+2; Pair d+3; Small d+4; Large 2*d+2*r+4*W+10+max(0,4*g-3); at most one index hash per step; no more service steps than the full builder; caller-owned child capacities, count and birth-index allocation, stack and fixed-size copying are charged",
                "compact_root_interval_cases": {"source_oracle_matched_paused_builds": 5103, "profiles": [[3, 2], [4, 4], [16, 2]],
                    "budgets": [1, 7, "all"], "active_stages": 15, "node_forms": 4, "birth_cardinalities": [0, 1, "multiple"], "malformed_child_families": 6},
                "compact_root_interval_checks": "independent source-only root and exact full inline-group output equality; exact hashes, byte/compression counts, service steps, allocations and final entry-only capacity; zero-budget pauses and missing-root checks; bad order, duplicate keys, missing groups, zero/oversized counts and outside geometry fail closed",
                "streaming_compact_controller": "additional digest-only current-state reconstruction with four queued runs, one active inline job and four tagged recent roots per height; same release seeds and original ready-cover checkpoint bytes; no events, old checkpoints or proof archive; integrated into raw source replay and current-only signing",
                "streaming_compact_cost": "service quota 128*2^b per active height; at most one source-run allocation per append; separately counted actual partial-job hashes, root-cache reads/writes and publication work; live entry capacity bounded by 14*sum_h min(D,2^h) in the checked fixtures; no RSS/allocator or elapsed-time claim",
                "streaming_compact_cases": {"small_source_only_checkpoints": 14256, "historical_query_verifications": 6912,
                    "historical_extension_verifications": 864, "larger_source_events": 24594, "larger_streams": 6, "larger_stream_length": 4099,
                    "base_heights": [0, 1, 2, 4], "profiles": [[3, 2], [4, 4], [16, 2]], "forced_collision_seeds": True},
                "streaming_compact_checks": "original ready-cover roots and exact release transcript order match the full producer; independent source groups and recent roots at every small boundary and across six large streams; large independent checkpoint samples; current/full job hash progress can differ and both actual ledgers are charged; bounded service, queue/liveness/capacity checks, original historical queries after later appends; interrupted seeds, count overflow and missing internal runs prevent later publication",
                "scheduled_compact_archive": "separate base-height-bound profile; at most one active job and four queued runs per height, service quota 128*2^b per active height, original-count ready covers, stable closure slots, release-time seeds only for Large nodes, cached queued roots and shared-prefix publication; original history/summary/latest/suffix/source/extension proofs preserved after later completions; semantic audit still required",
                "scheduled_compact_cases": {"independent_original_checkpoints": 1782,
                    "historical_queries": 10692, "summary_and_latest_queries": 10692,
                    "suffix_absence_cases": 42768, "source_inclusions": 5850, "chronological_extensions": 6318,
                    "larger_append_boundaries": 4104, "larger_ready_node_roots": 8128,
                    "larger_original_history_and_latest_queries": 288, "forced_collision_query_cases": 192},
                "scheduled_compact_cost_checks": "per-append service, level visits, active deadline and queue bounds; exact construction ledger including unfinished jobs and publication leaf rehashing; bounded original-prefix searches; constant-size seed previews; charged node-slot and descriptor growth; separate retained, queued, active-job and publication capacities; initial fold hashes shared by cache and core rather than recomputed; no process allocator or wall-clock measurement",
                "scheduled_compact_security_checks": "independent source-only node bytes and leaf-reduction readiness oracle; all original release transcripts checked after future appends; wrong log/density/small-limit/delay/count/shape and altered source/extension rejected; seed-callback interruption poisons all checkpoints; native profile limits; a forged counter with valid typed source inclusion demonstrates that semantic reconstruction is still essential",
                "matched_raw_backends": "common raw projection bytes for complete Compact and Persistent backends, separately bound backend/profile roots and outer checkpoints; marker for every raw record, sorted unique hashed labels, exact payloads and original raw-boundary history/latest/suffix/source/extension queries; own-state raw replay with no retained raw payloads and exact per-event checkpoint/seed transcripts; same native source/quorum assumptions and signature engine under new policy/message domains",
                "matched_raw_cases": {"profiles": ["persistent", "compact(3,2,0)", "compact(4,4,2)", "compact(16,2,4)"],
                    "independent_original_boundary_roots": 272, "independent_event_checkpoint_roots": 1560,
                    "historical_queries": 1632, "latest_queries": 1632, "suffix_absence_cases": 6528,
                    "mapped_event_inclusions": 1560, "raw_source_inclusions": 612, "paired_extensions": 684,
                    "own_state_replayed_source_records": 264, "raw_record_mutations": 7, "latest_mutations": 4,
                    "rejected_transcript_mutations": 39, "self_consistent_false_indexes": 4},
                "matched_raw_independence": "literal raw profile/key/marker/event/checkpoint encodings and known fixture label sets, recursive raw source roots, source-only compact byte oracle plus independent readiness reduction, independently rebuilt sorted persistent tries/hash chains/chronological peaks; no production mapper or raw encoder supplies expected results",
                "matched_raw_cost_checks": "both raw-byte hash passes and all duplicate label hashes charged; exact construction hash deltas, bounded compact service, distinct persistent operation counters, output copying without latest history enumeration; original full-state producer/auditor index/source capacities equal, additional streaming Persistent auditor separately counted; source-root folds and historical persistent wrapper hashes separately reported; no allocator or latency measurement in this suite",
                "matched_raw_security_checks": "deterministic fixtures and all-collision seeds, original proof/transcript stability after future appends, cross-profile/backend/context/query rejection, mapping failures before mutation remain recoverable, interrupted mutation and audit rejection poison checkpoints, exact missing/excess seeds, authentic-source false-index rejection, changed deferred seed accepted while pending and rejected at the affected ready boundary",
                "matched_raw_certificates": "RawReplayPolicy pins the exact raw/backend profile, separate source key, unique sorted auditor roster and enumerated quorum rule; RawSigningSession owns a RawAuditReplica, independently ingests exact raw bytes/transcripts and signs only its accepted current boundary after authenticating the common source statement; CertifiedRawLog wraps verified original queries and paired extensions",
                "matched_raw_certificate_cases": {"profiles": ["persistent", "compact(3,2,0)", "compact(4,4,2)"],
                    "original_certificates": 12, "historical_queries": 48, "latest_queries": 48,
                    "suffix_absence_cases": 48, "paired_extensions": 30,
                    "core_fixture_own_state_signer_advances": 153, "certificate_mutations": 57,
                    "authentic_source_false_indexes_refused": 3},
                "matched_raw_certificate_checks": "literal policy/source/replay byte encodings, source signature sharing across backends, 1+q signature checks and charged identifier searches, producer/signer index/source capacity and construction-work parity, retained old certificate verification with old-boundary signing refused, key-role/profile/policy/backend/legacy-domain separation, failed replay prevents further signing, one dishonest vote or repeated copies cannot meet quorum",
                "streaming_persistent_replay": "explicit additional forward-only auditor and signer for the exact existing Persistent profile; ephemeral radix map with current key/count/head/latest/hash, cached event-chronology frontier and RFC raw-source frontier; no Events, postings, old nodes/roots or raw payload archive; existing full-state APIs and all producer historical proofs unchanged",
                "streaming_persistent_cases": {"independent_digest_checkpoints": 1036, "source_oracle_raw_checkpoints": 145,
                    "hot_raw_transitions": 4099, "maximum_radix_depth": 256, "malformed_transition_types": 12,
                    "false_index_rejected": True, "mapper_interruption_and_count_overflow_sticky": True},
                "streaming_persistent_cost_checks": "one current leaf per distinct mapped key and D-1 branches; O(D+log L+log N) fixed-width state; map capacity fixed on hot streams; exact current index hash ledger 6+8L+D+R-popcount(L), with R rehashed branches equal to complete baseline historical branch copies; both raw hash passes and all projection work retained; frontier level/carry/fold and segmented capacity counts explicit, not process-allocator measurements",
                "streaming_persistent_certificate_cases": {"decoded_q3_certificates": 4, "full_state_vote_substitution_certificates": 4,
                    "own_state_signer_advances": 51, "original_histories_and_latest": 16, "suffix_predicates": 64, "paired_extensions": 10},
                "streaming_persistent_certificate_checks": "same pinned policy, source/replay message bytes and 10034-byte q3 envelope; existing detached verifier accepts own-state streaming attestations; old-boundary signing, wrong source signature, wrong policy, unknown signer and failed replay rejected; no durable recovery supplied",
                "streaming_compact_raw_replay": "explicit Compact-only raw auditor owns its live-run scheduler and RFC source frontier; independently maps every raw record and checks every event checkpoint; same profile, original source boundaries, publication schedule and release seeds as complete producer; retains no raw payloads, events or original checkpoint archive",
                "streaming_compact_raw_cases": {"source_oracle_raw_checkpoints": 1160, "profiles": [[3, 2, 0], [4, 4, 2], [16, 2, 4], [3, 4, 2]],
                    "seed_modes": ["deterministic fixture", "all collisions"], "malformed_transition_cases": 52,
                    "authentic_source_false_index_rejections": 4, "missing_and_excess_seeds_reject_immediately": True,
                    "changed_seed_release_event": 193, "changed_seed_first_rejected_event": 256},
                "streaming_compact_raw_cost_checks": "exact independent index/source roots and complete replica checkpoint equality; separate projection/second-source-pass counters, actual current-builder index hash deltas and cumulative service no greater than full builder, equal declared per-event service bounds, exact seed consumption; current/full hash progress need not match; no memory advantage assumed from small fixtures",
                "streaming_compact_certificate_cases": {"decoded_q3_certificates": 8, "full_state_vote_substitution_certificates": 8,
                    "own_state_signer_advances": 102, "original_histories_and_latest": 32, "suffix_predicates": 128, "paired_extensions": 20},
                "streaming_compact_certificate_checks": "same pinned policy, source/replay domains and 10040-byte q3 Compact envelope; original history/latest/suffix/extension verification after future appends; old-boundary signing, bad source signature, wrong policy/backend, unknown signer and failed replay rejected; mapper interruption and native count overflow leave raw auditors poisoned; no durable recovery supplied",
                "raw_wire_format": "ATSRAW01 envelope with one-byte message/backend/variant/option tags, fixed digest/seed arrays, big-endian u64 counts/positions/vector lengths and typed u32/u16 fields; uncompressed lossless History/Latest/Extension/Certificate encoding shared by both raw backends; parsing is not authentication",
                "raw_wire_cases": {"independent_literal_messages": 2, "literal_truncations": 341,
                    "single_byte_canonicality_mutations": 1364, "original_raw_history_queries": 432,
                    "original_raw_latest_and_suffix_queries": 432, "paired_extensions": 684,
                    "digest_history_and_summary_pairs": 1008, "query_and_birth_forms": 12,
                    "decoded_authenticated_certificates": 4},
                "raw_wire_checks": "length versus remaining-byte/minimum-element bounds before fallible vector reservation, native integer conversion, native-bit-width Split recursion, unknown tags, incomplete and trailing input, byte-exact round trips, all query/group birth forms including forced collisions, complete old raw queries from decoded proofs, decoded signature verification and tampered-signature rejection",
                "raw_wire_certificate_bytes_at_quorum_three": {"persistent": 10034, "compact": 10040,
                    "signature_subtotal": 9680, "includes": "envelope, policy ID, full checkpoint/profile, vector framing, source signature and three signer-ID/signature pairs; pinned public keys/policy state are separate"},
                "certificate_checks": "quorum formula independently enumerated through seven auditors and native limits, source/auditor/old-backend domain separation, duplicate votes, altered policy/counts/roots/signatures, historical certificate reuse, and authentic-source false-index rejection by honest raw replay",
                "signature_sizes": {"public_key_bytes": 1312, "signature_bytes": 2420,
                    "quorum_three_plus_source_signature_bytes": 9680},
                "dependency_reuse": "previous local crate's public RFC source archive and mapper interface only; old index tests and frozen performance measurements are not rerun",
                "historical_stability": "proofs and checkpoints rechecked after later appends",
                "trust_boundary": "query verifier requires authenticated and fully semantically audited checkpoint; a false-zero index with a self-consistent hash is deliberately accepted before independent replay rejects its root",
                "reference_replay_limit": "the separately implemented synchronous oracle can spend linear work at one tick; signing sessions use the bounded scheduled replica instead",
                "not_validated": ["durable auditor state or rollback protection", "general probability theorem or full-width independence proof", "independent uniform seed sampling", "general CT parsing and RFC STH authentication", "production cryptographic validation or end-to-end quantum security parameters", "independent live-allocation counter for current compact and persistent layouts", "production wall-clock latency", "performance", "novelty"],
                "exit_code": result.returncode,
                "test_runs": [{"status": status, "passed": int(passed), "failed": int(failed), "ignored": int(ignored)} for status, passed, failed, ignored in summaries],
                "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "command": command, "raw_log": str(raw.relative_to(repo)),
                "raw_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
                "sources_sha256": {str(p.relative_to(here)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
                "local_dependency_sources_sha256": {str(p.relative_to(repo)): hashlib.sha256(p.read_bytes()).hexdigest() for p in dependency_sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
