//! Deterministic cost diagnostic for the prior-art belt reference.
//! Proof invalidation is distinct from writes to a shared historical archive.
//! This is not a timing benchmark or a new transparency-log construction.

#[allow(dead_code)]
#[path = "support/belt.rs"]
mod belt;
#[allow(dead_code)]
#[path = "support/belt_proofs.rs"]
mod proofs;

use belt::Belt;
use serde_json::json;

fn main() -> ats::Result<()> {
    const LAST_OLD_SIZE: u64 = 256;
    let mut log = Belt::default();
    log.append(&0_u64.to_be_bytes())?;
    let mut rows = Vec::new();
    let mut all_stale_rejected = 0_u64;
    let mut all_historical_accepted = 0_u64;
    let mut all_fresh_accepted = 0_u64;
    let mut all_changed_transcripts = 0_u64;

    for old_size in 1..=LAST_OLD_SIZE {
        let old = log.checkpoint_at(old_size)?;
        let old_proofs = (0..old_size)
            .map(|index| log.prove_inclusion(index, old_size))
            .collect::<ats::Result<Vec<_>>>()?;
        let hashes_before = log.internal_hashes();
        let archive_before = log.archived_hashes();

        // These counters bracket append only, including its maintained root.
        log.append(&old_size.to_be_bytes())?;
        let append_internal_hashes = log.internal_hashes() - hashes_before;
        let appended_archive_hashes = log.archived_hashes() - archive_before;
        assert!(append_internal_hashes <= 5);
        assert!((1..=2).contains(&appended_archive_hashes));
        let new = log.checkpoint_at(old_size + 1)?;
        assert_ne!(old.root, new.root);
        assert_eq!(new.root, log.root());
        assert_eq!(
            log.archived_hashes() as u64,
            2 * new.size - u64::from((new.size + 1).ilog2())
        );

        let mut stale_rejected = 0_u64;
        let mut changed_transcripts = 0_u64;
        for (index, previous) in old_proofs.iter().enumerate() {
            let index = index as u64;
            let record = index.to_be_bytes();
            // Historical validity survives the append. Verification is detached.
            proofs::verify_inclusion(&old, index, &record, previous)?;
            all_historical_accepted += 1;
            if proofs::verify_inclusion(&new, index, &record, previous).is_err() {
                stale_rejected += 1;
            }
            let fresh = log.prove_inclusion(index, new.size)?;
            proofs::verify_inclusion(&new, index, &record, &fresh)?;
            all_fresh_accepted += 1;
            changed_transcripts += u64::from(fresh.siblings != previous.siblings);
        }
        assert_eq!(stale_rejected, old_size);
        assert_eq!(changed_transcripts, old_size);
        all_stale_rejected += stale_rejected;
        all_changed_transcripts += changed_transcripts;
        proofs::verify_consistency(&old, &new, &log.prove_consistency(old.size, new.size)?)?;

        rows.push(json!({
            "old_size": old_size,
            "new_size": new.size,
            "stale_proofs_rejected_at_new_checkpoint": stale_rejected,
            "changed_inclusion_transcripts": changed_transcripts,
            "historical_proofs_accepted_at_old_checkpoint": old_size,
            "fresh_proofs_accepted_at_new_checkpoint": old_size,
            "append_internal_hashes": append_internal_hashes,
            "new_archive_hashes": appended_archive_hashes,
            "archive_hashes": log.archived_hashes(),
            "consistency_accepted": true
        }));
    }

    let pairs = LAST_OLD_SIZE * (LAST_OLD_SIZE + 1) / 2;
    assert_eq!(all_historical_accepted, pairs);
    assert_eq!(all_fresh_accepted, pairs);
    assert_eq!(all_stale_rejected, pairs);
    assert_eq!(all_changed_transcripts, pairs);
    println!(
        "{}",
        json!({
            "schema": "ats-proof-invalidation-diagnostic-v1",
            "scope": "Published belt reference; deterministic proof/state cost distinction, not a timing experiment or an estimate of a random-set lower-bound parameter.",
            "records": "Distinct big-endian u64 counters, generated as deterministic fixtures; general record-storage costs are not measured.",
            "last_old_size": LAST_OLD_SIZE,
            "checks": {
                "historical_acceptances": all_historical_accepted,
                "fresh_acceptances": all_fresh_accepted,
                "stale_rejections": all_stale_rejected,
                "changed_transcripts": all_changed_transcripts,
                "consistency_acceptances": LAST_OLD_SIZE
            },
            "max_internal_hashes_per_append": log.max_append_hashes(),
            "final_archive_hashes": log.archived_hashes(),
            "rows": rows
        })
    );
    Ok(())
}
