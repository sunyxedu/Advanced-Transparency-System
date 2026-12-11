//! Matched native certification for both raw backends. These domains differ
//! from legacy ProjectionArchive certificates. Signer state is in-memory only.
use crate::{Hash, CertificateWork, CertificationError, ReplayPublicKey, ReplaySigningKey, ReplayAttestation,
    RawLogContext, RawLogCheckpoint, RawAuditReplica, RawAuditMemory, RawAppendWork, RawEventTranscript,
    ProjectionMapper, RawHistoryProof, RawLatestProof, RawExtensionProof, RawRecordResult,
    verify_raw_history, verify_raw_latest, verify_raw_suffix_absence, verify_raw_extension};
use crate::certification::{sign, verify, valid_quorum};
use crate::raw_log::valid_shape;
use crate::{RawStreamingPersistentAudit, RawStreamingAuditMemory, RawStreamingAuditWork};
use crate::{RawStreamingCompactAudit, RawStreamingCompactMemory, RawStreamingCompactWork};
use crate::{RawPerfectEventTranscript, RawStreamingPerfectAudit, RawStreamingPerfectMemory, RawStreamingPerfectWork};
use crate::{SetChainScheduledAppend, RawStreamingSetChainAudit, RawStreamingSetChainMemory, RawStreamingSetChainWork};
use crate::{RawTemporalEventTranscript, RawTemporalAudit, RawTemporalAuditMemory, RawTemporalAuditWork};
use crate::{CappedScheduledAppend, RawStreamingCappedAudit, RawStreamingCappedMemory, RawStreamingCappedWork};
use ats_grouped_catalog_research::{SourceCheckpoint, source_leaf_digest, verify_source_inclusion};
use ml_dsa::Keypair;
use sha2::{Digest, Sha256};

fn source_message(context: RawLogContext, source: SourceCheckpoint) -> Vec<u8> {
    let mut bytes = b"ats-raw/native-source/ml-dsa-44/v1\0".to_vec();
    bytes.extend(context.source_id); bytes.extend(context.source_format);
    bytes.extend((source.count as u64).to_be_bytes()); bytes.extend(source.root); bytes
}
fn replay_message(policy: Hash, cp: RawLogCheckpoint) -> Vec<u8> {
    let mut bytes = b"ats-raw/semantic-replay/ml-dsa-44/v1\0".to_vec();
    bytes.extend(policy); cp.context.encode(&mut bytes);
    bytes.extend((cp.source_count as u64).to_be_bytes()); bytes.extend(cp.source_root);
    bytes.extend((cp.index.count as u64).to_be_bytes()); bytes.extend(cp.index.root); bytes
}
/// The source statement binds exact raw bytes/count/format/identity and may be
/// shared across index backends. It is not an RFC CT STH or semantic attestation.
pub fn sign_raw_source(key: &ReplaySigningKey, context: RawLogContext, source: SourceCheckpoint) -> Result<Vec<u8>, CertificationError> {
    sign(key, &source_message(context, source))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawReplayCertificate { pub policy_id: Hash, pub checkpoint: RawLogCheckpoint,
    pub source_signature: Vec<u8>, pub attestations: Vec<ReplayAttestation> }

/// The verifier pins this roster and its fault assumptions independently of
/// untrusted certificate metadata. Operators, not just keys, must be distinct.
pub struct RawReplayPolicy {
    context: RawLogContext, source_key: ReplayPublicKey, auditors: Vec<ReplayPublicKey>,
    faults: usize, quorum: usize, id: Hash,
}
impl RawReplayPolicy {
    pub fn new(context: RawLogContext, source_key: ReplayPublicKey, mut auditors: Vec<ReplayPublicKey>, faults: usize, quorum: usize) -> Result<Self, CertificationError> {
        if !context.profile.valid() { return Err(CertificationError::InvalidContext); }
        if !valid_quorum(auditors.len(), faults, quorum) { return Err(CertificationError::InvalidPolicy); }
        auditors.sort_unstable_by_key(ReplayPublicKey::id);
        if auditors.windows(2).any(|p| p[0].id() == p[1].id()) || auditors.iter().any(|key| key.id() == source_key.id()) {
            return Err(CertificationError::DuplicateKey);
        }
        let mut hash = Sha256::new(); hash.update(b"ats-raw/replay-policy/ml-dsa-44/v1\0");
        let mut bytes = Vec::new(); context.encode(&mut bytes); hash.update(bytes); hash.update(source_key.as_bytes());
        for number in [auditors.len(), faults, quorum] { hash.update((number as u64).to_be_bytes()); }
        for key in &auditors { hash.update(key.as_bytes()); }
        Ok(Self { context, source_key, auditors, faults, quorum, id: hash.finalize().into() })
    }
    pub fn id(&self) -> Hash { self.id }
    pub fn context(&self) -> RawLogContext { self.context }
    pub fn quorum(&self) -> usize { self.quorum }
    pub fn fault_bound(&self) -> usize { self.faults }
    pub fn auditors(&self) -> &[ReplayPublicKey] { &self.auditors }
    pub fn heap_bytes(&self) -> usize { self.auditors.capacity() * std::mem::size_of::<ReplayPublicKey>() }
    fn signer(&self, id: Hash, work: &mut CertificateWork) -> Option<&ReplayPublicKey> {
        let index = self.auditors.binary_search_by(|key| { work.key_search_comparisons += 1; key.id().cmp(&id) }).ok()?;
        Some(&self.auditors[index])
    }
    fn source(&self, cp: RawLogCheckpoint, signature: &[u8]) -> Result<(), CertificationError> {
        if !valid_shape(self.context, cp) { return Err(CertificationError::InvalidCheckpoint); }
        if !verify(&self.source_key, &source_message(self.context, cp.source()), signature) { return Err(CertificationError::InvalidSourceSignature); }
        Ok(())
    }
    pub fn authenticate(&self, certificate: &RawReplayCertificate) -> Result<(CertifiedRawLog, CertificateWork), CertificationError> {
        if certificate.policy_id != self.id { return Err(CertificationError::WrongPolicy); }
        if certificate.attestations.len() != self.quorum || certificate.attestations.windows(2).any(|p| p[0].signer >= p[1].signer) {
            return Err(CertificationError::InvalidQuorum);
        }
        self.source(certificate.checkpoint, &certificate.source_signature)?;
        let mut work = CertificateWork { source_signature_checks: 1, signature_bytes: certificate.source_signature.len(), ..Default::default() };
        let message = replay_message(self.id, certificate.checkpoint);
        for attestation in &certificate.attestations {
            let key = self.signer(attestation.signer, &mut work).ok_or(CertificationError::UnknownSigner)?;
            if !verify(key, &message, &attestation.signature) { return Err(CertificationError::InvalidReplaySignature); }
            work.replay_signature_checks += 1; work.signature_bytes += attestation.signature.len();
        }
        Ok((CertifiedRawLog { policy_id: self.id, checkpoint: certificate.checkpoint }, work))
    }
}

/// Constructed only by successful certificate verification under a pinned
/// policy; soundness still assumes honest replay and signature/hash security.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedRawLog { policy_id: Hash, checkpoint: RawLogCheckpoint }
impl CertifiedRawLog {
    pub fn policy_id(&self) -> Hash { self.policy_id }
    pub fn checkpoint(&self) -> RawLogCheckpoint { self.checkpoint }
    pub fn verify_history<'a>(&self, label: &[u8], proof: &'a RawHistoryProof) -> Option<&'a [RawRecordResult]> {
        verify_raw_history(self.checkpoint.context, self.checkpoint, label, proof)
    }
    pub fn verify_latest<'a>(&self, label: &[u8], proof: &'a RawLatestProof) -> Option<Option<&'a RawRecordResult>> {
        verify_raw_latest(self.checkpoint.context, self.checkpoint, label, proof)
    }
    pub fn verify_suffix_absence(&self, label: &[u8], start: usize, proof: &RawLatestProof) -> bool {
        verify_raw_suffix_absence(self.checkpoint.context, self.checkpoint, label, start, proof)
    }
    pub fn verify_source(&self, position: usize, input: &[u8], proof: &[Hash]) -> bool {
        verify_source_inclusion(&self.checkpoint.source(), position, &source_leaf_digest(input), proof)
    }
    pub fn verify_extension(&self, new: &Self, proof: &RawExtensionProof) -> bool {
        self.policy_id == new.policy_id && verify_raw_extension(self.checkpoint.context, self.checkpoint, new.checkpoint, proof)
    }
}

/// Own-state raw replay, not imported producer state. Only the current accepted
/// boundary may be signed. Recreating a session with the same key is not recovery;
/// deployment would require durable monotonic state and an explicit fault model.
pub struct RawSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawAuditReplica<M>, last_work: Option<RawAppendWork> }
impl<M: ProjectionMapper> RawSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawAuditReplica::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    /// Excludes mapper/key-library workspace and the externally retained policy.
    pub fn replay_memory(&self) -> RawAuditMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawAppendWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawEventTranscript], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

/// Same policy, signed message and wire certificate as RawSigningSession,
/// with an explicit current-only Persistent replay engine. No old-state import
/// or signing bypass; deployment still requires durable monotonic state.
pub struct RawStreamingSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawStreamingPersistentAudit<M>, last_work: Option<RawStreamingAuditWork> }
impl<M: ProjectionMapper> RawStreamingSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawStreamingPersistentAudit::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    pub fn replay_memory(&self) -> RawStreamingAuditMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawStreamingAuditWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawEventTranscript], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

/// Same pinned policy and message format, using current-only Compact replay.
/// Only the current successful raw boundary can be attested; no durable state.
pub struct RawStreamingCompactSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawStreamingCompactAudit<M>, last_work: Option<RawStreamingCompactWork> }
impl<M: ProjectionMapper> RawStreamingCompactSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawStreamingCompactAudit::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    pub fn replay_memory(&self) -> RawStreamingCompactMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawStreamingCompactWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawEventTranscript], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

/// Same pinned source/replay policy with independent current-only Perfect audit.
pub struct RawStreamingPerfectSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawStreamingPerfectAudit<M>, last_work: Option<RawStreamingPerfectWork> }
impl<M: ProjectionMapper> RawStreamingPerfectSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawStreamingPerfectAudit::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    pub fn replay_memory(&self) -> RawStreamingPerfectMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawStreamingPerfectWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawPerfectEventTranscript], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

/// Same pinned source/replay policy with independent current-only set-chain audit.
pub struct RawStreamingSetChainSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawStreamingSetChainAudit<M>, last_work: Option<RawStreamingSetChainWork> }
impl<M: ProjectionMapper> RawStreamingSetChainSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawStreamingSetChainAudit::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    pub fn replay_memory(&self) -> RawStreamingSetChainMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawStreamingSetChainWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[SetChainScheduledAppend], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

/// Same pinned source/replay policy with independent current-only capped audit.
pub struct RawStreamingCappedSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawStreamingCappedAudit<M>, last_work: Option<RawStreamingCappedWork> }
impl<M: ProjectionMapper> RawStreamingCappedSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawStreamingCappedAudit::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    pub fn replay_memory(&self) -> RawStreamingCappedMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawStreamingCappedWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[CappedScheduledAppend], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

/// Same pinned policy with own-raw temporal replay. The auditor retains its own
/// key history for interval reconstruction; it has no producer proof archive.
pub struct RawTemporalSigningSession<M> { policy_id: Hash, signer: Hash, key: ReplaySigningKey,
    replay: RawTemporalAudit<M>, last_work: Option<RawTemporalAuditWork> }
impl<M: ProjectionMapper> RawTemporalSigningSession<M> {
    pub fn new(policy: &RawReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id();
        if policy.signer(signer, &mut CertificateWork::default()).is_none() { return Err(CertificationError::UnknownSigner); }
        Ok(Self { policy_id: policy.id, signer, key, replay: RawTemporalAudit::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<RawLogCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    pub fn replay_memory(&self) -> RawTemporalAuditMemory { self.replay.memory() }
    pub fn last_advance_work(&self) -> Option<RawTemporalAuditWork> { self.last_work }
    pub fn advance(&mut self, input: &[u8], transcript: &[RawTemporalEventTranscript], claimed: RawLogCheckpoint) -> Result<RawLogCheckpoint, CertificationError> {
        self.last_work = None; let (cp, work) = self.replay.advance(input, transcript, claimed)?;
        self.last_work = Some(work); Ok(cp)
    }
    pub fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != cp { return Err(CertificationError::ReplayMismatch); }
        policy.source(cp, source_signature)?;
        Ok(ReplayAttestation { signer: self.signer, signature: sign(&self.key, &replay_message(self.policy_id, cp))? })
    }
}

#[cfg(test)]
#[path = "raw_certification_tests.rs"]
mod tests;
