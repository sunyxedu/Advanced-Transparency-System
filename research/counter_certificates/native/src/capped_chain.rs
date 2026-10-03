//! Typed global chronology for a proposed distinct-capped set index. Source
//! replay must establish the cap-one classification and canonical chain heads;
//! these detached hash relations cannot establish those semantic invariants.
use sha2::{Digest, Sha256};
use crate::{Hash, Interval, PackedSetRoot, SetChainContext, SetChainLeaf, set_chain_branch};

const PROFILE_DOMAIN: &[u8] = b"ats-capped-chain/profile/v1\0";
pub(crate) const PLAIN_DOMAIN: &[u8] = b"ats-capped-chain/plain/v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CappedChainContext { chain: SetChainContext }
impl CappedChainContext {
    /// Two setup hashes. Pins cap one, a single global source chain and the
    /// distinct-count snapshot schedule. No quantum security level is claimed.
    pub fn new(log_context: Hash) -> Self {
        let mut h = Sha256::new(); h.update(PROFILE_DOMAIN); h.update(log_context);
        h.update(1u64.to_be_bytes()); Self { chain: SetChainContext::new(h.finalize().into()) }
    }
    pub fn chain(self) -> SetChainContext { self.chain }
    pub fn binding(self) -> Hash { self.chain.binding() }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CappedBranch { Plain, FullSet(PackedSetRoot) }

/// FullSet uses the existing exact-set relation in this separate context.
/// Plain binds only chronological children and NEVER proves key exclusion.
pub fn capped_chain_branch(context: CappedChainContext, interval: Interval,
    kind: CappedBranch, children: [Hash; 2]) -> Option<Hash>
{
    match kind {
        CappedBranch::FullSet(set) => set_chain_branch(context.chain, interval, set, children),
        CappedBranch::Plain => {
            if interval.height == 0 { return None; } interval.end()?;
            let mut h = Sha256::new(); h.update(PLAIN_DOMAIN); h.update(context.binding());
            h.update((interval.start as u64).to_be_bytes()); h.update((interval.height as u64).to_be_bytes());
            h.update(children[0]); h.update(children[1]); Some(h.finalize().into())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CappedStep { pub branch: CappedBranch, pub sibling: Hash }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CappedSourceProof { pub leaf: SetChainLeaf, pub path: Vec<CappedStep> }

pub fn verify_capped_chain_path(context: CappedChainContext, mut interval: Interval,
    ancestor: Interval, mut root: Hash, path: &[CappedStep]) -> Option<Hash>
{
    if !ancestor.contains(interval) || path.len() != (ancestor.height - interval.height) as usize { return None; }
    for step in path {
        let height = interval.height.checked_add(1)?; let size = 1usize.checked_shl(height)?;
        let parent = Interval { start: interval.start & !(size - 1), height };
        let children = if interval.start == parent.start { [root, step.sibling] } else { [step.sibling, root] };
        root = capped_chain_branch(context, parent, step.branch, children)?; interval = parent;
    }
    (interval == ancestor).then_some(root)
}

#[path = "capped_chain_query.rs"]
mod query;
pub use query::{CappedGapSibling, CappedGapStep, CappedGapAnchor, CappedGapProof,
    CappedOriginalSourceProof, CappedEndpoint, CappedClaim, CappedQueryProof, CappedSourceQuery,
    verify_capped_gap_latest, verify_capped_range_absence, verify_capped_original_source,
    verify_capped_latest, verify_capped_history, verify_capped_suffix_absence, verify_capped_source};

#[path = "capped_chain_extension.rs"]
mod extension;
pub use extension::{CappedOriginalExtensionProof, CappedExtensionWork, CappedExtensionProof,
    verify_capped_original_extension, verify_capped_original_extension_with_work, verify_capped_extension};

#[cfg(test)]
#[path = "capped_chain_oracle.rs"]
pub(crate) mod oracle;
#[cfg(test)]
#[path = "capped_chain_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "capped_chain_archive_tests.rs"]
mod archive_tests;
