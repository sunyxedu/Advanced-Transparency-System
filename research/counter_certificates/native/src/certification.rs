//! Native ML-DSA-44 source and semantic-replay certificates. This is not a
//! CT STH signature codec or a durable auditor service. The caller pins the
//! policy; honest signers need persistent, non-rollbackable replay state.
use crate::{Hash, ProjectionAppendWork, ProjectionAuditReplica, ProjectionCheckpoint, ProjectionContext, ProjectionEventTranscript,
    ProjectionError, ProjectionExtensionProof, ProjectionHistoryProof, ProjectionLatestProof, ProjectionMapper,
    RawRecordResult, verify_projection_extension, verify_projection_history,
    verify_projection_latest, verify_projection_suffix_absence};
use ats_grouped_catalog_research::{SourceCheckpoint, source_leaf_digest, verify_source_inclusion};
use crate::projection::valid_checkpoint_shape;
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa44, Signature, Signer, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub type ReplaySigningKey = ml_dsa::SigningKey<MlDsa44>;
pub const REPLAY_PUBLIC_KEY_BYTES: usize = 1312;
pub const REPLAY_SIGNATURE_BYTES: usize = 2420;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificationError {
    InvalidContext, InvalidPolicy, DuplicateKey, UnknownSigner, WrongPolicy,
    InvalidCheckpoint, InvalidSourceSignature, InvalidQuorum, InvalidReplaySignature,
    ReplayMismatch, SigningFailure, Projection(ProjectionError),
}

impl From<ProjectionError> for CertificationError {
    fn from(error: ProjectionError) -> Self { Self::Projection(error) }
}

/// Serialized keys keep policy storage explicit. Expanded ML-DSA matrices
/// are transient verification workspace, rather than a hidden per-key cache.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayPublicKey { id: Hash, bytes: [u8; REPLAY_PUBLIC_KEY_BYTES] }

impl ReplayPublicKey {
    pub fn from_bytes(bytes: [u8; REPLAY_PUBLIC_KEY_BYTES]) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"ats-counter/replay-signing-key/ml-dsa-44/v1\0");
        hash.update(bytes);
        Self { id: hash.finalize().into(), bytes }
    }
    pub fn from_verifying_key(key: &VerifyingKey<MlDsa44>) -> Self {
        Self::from_bytes(key.encode().as_slice().try_into().expect("ML-DSA-44 public key size"))
    }
    pub fn id(&self) -> Hash { self.id }
    pub fn as_bytes(&self) -> &[u8; REPLAY_PUBLIC_KEY_BYTES] { &self.bytes }
}

fn context_bytes(context: &ProjectionContext, bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&context.source_id);
    bytes.extend_from_slice(&context.source_format);
    bytes.extend_from_slice(&context.mapper_id);
    bytes.extend_from_slice(&context.base_height.to_be_bytes());
}

fn source_message(context: &ProjectionContext, source: &SourceCheckpoint) -> Vec<u8> {
    let mut bytes = b"ats-counter/native-source/ml-dsa-44/v1\0".to_vec();
    bytes.extend_from_slice(&context.source_id);
    bytes.extend_from_slice(&context.source_format);
    bytes.extend_from_slice(&(source.count as u64).to_be_bytes());
    bytes.extend_from_slice(&source.root);
    bytes
}

fn replay_message(policy_id: &Hash, checkpoint: &ProjectionCheckpoint) -> Vec<u8> {
    let mut bytes = b"ats-counter/semantic-replay/ml-dsa-44/v1\0".to_vec();
    bytes.extend_from_slice(policy_id);
    context_bytes(&checkpoint.context, &mut bytes);
    bytes.extend_from_slice(&(checkpoint.source_count as u64).to_be_bytes());
    bytes.extend_from_slice(&checkpoint.source_root);
    bytes.extend_from_slice(&(checkpoint.index.count as u64).to_be_bytes());
    bytes.extend_from_slice(&checkpoint.index.root);
    bytes
}

pub(crate) fn sign(key: &ReplaySigningKey, message: &[u8]) -> Result<Vec<u8>, CertificationError> {
    let signature: Signature<MlDsa44> = key.try_sign(message).map_err(|_| CertificationError::SigningFailure)?;
    Ok(signature.encode().as_slice().to_vec())
}

pub(crate) fn verify(key: &ReplayPublicKey, message: &[u8], bytes: &[u8]) -> bool {
    if bytes.len() != REPLAY_SIGNATURE_BYTES { return false; }
    let Ok(signature) = Signature::<MlDsa44>::try_from(bytes) else { return false; };
    let encoded = EncodedVerifyingKey::<MlDsa44>::from(key.bytes);
    VerifyingKey::<MlDsa44>::decode(&encoded).verify(message, &signature).is_ok()
}

/// Signs this experiment's source statement, not an RFC CT Signed Tree Head.
/// Real keys must be generated from secure randomness; fixed seeds are tests.
pub fn sign_native_source(key: &ReplaySigningKey, context: &ProjectionContext,
    source: &SourceCheckpoint) -> Result<Vec<u8>, CertificationError> {
    sign(key, &source_message(context, source))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayAttestation { pub signer: Hash, pub signature: Vec<u8> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayCertificate {
    pub policy_id: Hash,
    pub checkpoint: ProjectionCheckpoint,
    pub source_signature: Vec<u8>,
    /// Exactly q distinct signers in strictly increasing identifier order.
    pub attestations: Vec<ReplayAttestation>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CertificateWork {
    pub source_signature_checks: usize,
    pub replay_signature_checks: usize,
    pub key_search_comparisons: usize,
    pub signature_bytes: usize,
}

/// A locally trusted, fixed roster. Constructing a policy from untrusted
/// certificate metadata does not establish trust. Fault assumptions concern
/// distinct operators, not merely distinct keys. No key rotation is supplied.
pub struct ReplayPolicy {
    context: ProjectionContext,
    source_key: ReplayPublicKey,
    auditors: Vec<ReplayPublicKey>,
    fault_bound: usize,
    quorum: usize,
    id: Hash,
}

pub(crate) fn valid_quorum(auditors: usize, faults: usize, quorum: usize) -> bool {
    // Widen before arithmetic so native size limits cannot change the policy.
    faults < auditors && quorum <= auditors - faults && quorum > faults
        && 2 * quorum as u128 > auditors as u128 + faults as u128
}

impl ReplayPolicy {
    pub fn new(context: ProjectionContext, source_key: ReplayPublicKey,
        mut auditors: Vec<ReplayPublicKey>, fault_bound: usize, quorum: usize) -> Result<Self, CertificationError> {
        if context.index_context().is_err() { return Err(CertificationError::InvalidContext); }
        if !valid_quorum(auditors.len(), fault_bound, quorum) { return Err(CertificationError::InvalidPolicy); }
        auditors.sort_unstable_by_key(ReplayPublicKey::id);
        if auditors.windows(2).any(|pair| pair[0].id == pair[1].id) { return Err(CertificationError::DuplicateKey); }
        // Require separate source and auditor keys in this native profile.
        if auditors.iter().any(|key| key.id == source_key.id) { return Err(CertificationError::DuplicateKey); }
        let mut hash = Sha256::new();
        hash.update(b"ats-counter/replay-policy/ml-dsa-44/v1\0");
        let mut bytes = Vec::new();
        context_bytes(&context, &mut bytes);
        hash.update(bytes);
        hash.update(source_key.bytes);
        hash.update((auditors.len() as u64).to_be_bytes());
        hash.update((fault_bound as u64).to_be_bytes());
        hash.update((quorum as u64).to_be_bytes());
        for key in &auditors { hash.update(key.bytes); }
        Ok(Self { context, source_key, auditors, fault_bound, quorum, id: hash.finalize().into() })
    }
    pub fn id(&self) -> Hash { self.id }
    pub fn context(&self) -> ProjectionContext { self.context }
    pub fn quorum(&self) -> usize { self.quorum }
    pub fn fault_bound(&self) -> usize { self.fault_bound }
    pub fn auditors(&self) -> &[ReplayPublicKey] { &self.auditors }
    pub fn heap_bytes(&self) -> usize { self.auditors.capacity() * std::mem::size_of::<ReplayPublicKey>() }

    fn find_signer(&self, id: &Hash, work: &mut CertificateWork) -> Option<&ReplayPublicKey> {
        let found = self.auditors.binary_search_by(|key| {
            work.key_search_comparisons += 1;
            key.id.cmp(id)
        }).ok()?;
        Some(&self.auditors[found])
    }

    fn check_source(&self, checkpoint: &ProjectionCheckpoint, signature: &[u8]) -> Result<(), CertificationError> {
        if !valid_checkpoint_shape(self.context, *checkpoint) { return Err(CertificationError::InvalidCheckpoint); }
        let source = SourceCheckpoint { count: checkpoint.source_count, root: checkpoint.source_root };
        if !verify(&self.source_key, &source_message(&self.context, &source), signature) {
            return Err(CertificationError::InvalidSourceSignature);
        }
        Ok(())
    }

    pub fn authenticate(&self, certificate: &ReplayCertificate)
        -> Result<(CertifiedProjection, CertificateWork), CertificationError> {
        if self.id != certificate.policy_id { return Err(CertificationError::WrongPolicy); }
        let attestations = &certificate.attestations;
        if attestations.len() != self.quorum
            || attestations.windows(2).any(|pair| pair[0].signer >= pair[1].signer) {
            return Err(CertificationError::InvalidQuorum);
        }
        self.check_source(&certificate.checkpoint, &certificate.source_signature)?;
        let mut work = CertificateWork { source_signature_checks: 1,
            signature_bytes: certificate.source_signature.len(), ..Default::default() };
        let message = replay_message(&self.id, &certificate.checkpoint);
        for attestation in attestations {
            let key = self.find_signer(&attestation.signer, &mut work).ok_or(CertificationError::UnknownSigner)?;
            if !verify(key, &message, &attestation.signature) { return Err(CertificationError::InvalidReplaySignature); }
            work.replay_signature_checks += 1;
            work.signature_bytes += attestation.signature.len();
        }
        Ok((CertifiedProjection { policy_id: self.id, checkpoint: certificate.checkpoint }, work))
    }
}

/// Produced only after validating a certificate under a pinned policy.
/// Correctness is conditional on its honest-replay and key-security premises.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedProjection { policy_id: Hash, checkpoint: ProjectionCheckpoint }

impl CertifiedProjection {
    pub fn policy_id(&self) -> Hash { self.policy_id }
    pub fn checkpoint(&self) -> &ProjectionCheckpoint { &self.checkpoint }
    pub fn verify_history<'a>(&self, label: &[u8], proof: &'a ProjectionHistoryProof) -> Option<&'a [RawRecordResult]> {
        verify_projection_history(self.checkpoint.context, self.checkpoint, label, proof)
    }
    pub fn verify_latest<'a>(&self, label: &[u8], proof: &'a ProjectionLatestProof) -> Option<Option<&'a RawRecordResult>> {
        verify_projection_latest(self.checkpoint.context, self.checkpoint, label, proof)
    }
    pub fn verify_suffix_absence(&self, label: &[u8], start: usize, proof: &ProjectionLatestProof) -> bool {
        verify_projection_suffix_absence(self.checkpoint.context, self.checkpoint, label, start, proof)
    }
    pub fn verify_source(&self, position: usize, input: &[u8], proof: &[Hash]) -> bool {
        verify_source_inclusion(&self.checkpoint.source(), position, &source_leaf_digest(input), proof)
    }
    pub fn verify_extension(&self, new: &Self, proof: &ProjectionExtensionProof) -> bool {
        self.policy_id == new.policy_id && verify_projection_extension(self.checkpoint.context,
            self.checkpoint, new.checkpoint, proof)
    }
}

/// One in-memory honest replay session. It cannot sign an incomplete, old or
/// mismatched boundary. Recreating it with the same key is NOT crash recovery:
/// a deployment must restore and atomically persist monotonic signing state.
pub struct ReplaySigningSession<M> {
    policy_id: Hash,
    signer: Hash,
    key: ReplaySigningKey,
    replay: ProjectionAuditReplica<M>,
    last_work: Option<ProjectionAppendWork>,
}

impl<M: ProjectionMapper> ReplaySigningSession<M> {
    pub fn new(policy: &ReplayPolicy, key: ReplaySigningKey, mapper: M) -> Result<Self, CertificationError> {
        let signer = ReplayPublicKey::from_verifying_key(&key.verifying_key()).id;
        if policy.find_signer(&signer, &mut CertificateWork::default()).is_none() {
            return Err(CertificationError::UnknownSigner);
        }
        Ok(Self { policy_id: policy.id, signer, key,
            replay: ProjectionAuditReplica::new(policy.context, mapper)?, last_work: None })
    }
    pub fn signer(&self) -> Hash { self.signer }
    pub fn checkpoint(&self) -> Result<ProjectionCheckpoint, CertificationError> { Ok(self.replay.checkpoint()?) }
    /// Excludes mapper/key-library workspace and externally retained policy bytes.
    pub fn replay_heap_bytes(&self) -> usize { self.replay.heap_bytes() }
    pub fn last_advance_work(&self) -> Option<ProjectionAppendWork> { self.last_work }
    pub fn advance(&mut self, leaf_input: &[u8], transcript: &[ProjectionEventTranscript],
        claimed: ProjectionCheckpoint) -> Result<ProjectionCheckpoint, CertificationError> {
        self.last_work = None;
        let (checkpoint, work) = self.replay.advance(leaf_input, transcript, claimed)?;
        self.last_work = Some(work);
        Ok(checkpoint)
    }
    pub fn attest(&self, policy: &ReplayPolicy, checkpoint: &ProjectionCheckpoint,
        source_signature: &[u8]) -> Result<ReplayAttestation, CertificationError> {
        if policy.id != self.policy_id { return Err(CertificationError::WrongPolicy); }
        if self.replay.checkpoint()? != *checkpoint {
            return Err(CertificationError::ReplayMismatch);
        }
        policy.check_source(checkpoint, source_signature)?;
        let signature = sign(&self.key, &replay_message(&self.policy_id, checkpoint))?;
        Ok(ReplayAttestation { signer: self.signer, signature })
    }
}

#[cfg(test)]
#[path = "certification_tests.rs"]
mod tests;
