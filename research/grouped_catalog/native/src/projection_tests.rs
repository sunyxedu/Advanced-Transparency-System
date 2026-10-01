use super::*;
use std::collections::BTreeSet;

// A length-delimited test mapper, explicitly not an X.509/CT parser.
#[derive(Clone, Copy)]
struct FixtureMapper { mutation: u8 }

impl ProjectionMapper for FixtureMapper {
    fn id(&self) -> DigestBytes { [131; 32] }
    fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
        if input.first() != Some(&7) { return Err(MappingError::UnsupportedRecord); }
        let bytes = input.get(1..3).ok_or(MappingError::MalformedRecord)?;
        let count = u16::from_be_bytes(bytes.try_into().unwrap()) as usize;
        let mut cursor = 3;
        let mut labels = Vec::new();
        for _ in 0..count {
            let length = u16::from_be_bytes(input.get(cursor..cursor + 2)
                .ok_or(MappingError::MalformedRecord)?.try_into().unwrap()) as usize;
            cursor += 2;
            let label = input.get(cursor..cursor + length).ok_or(MappingError::MalformedRecord)?;
            cursor += length;
            labels.push(label.to_ascii_lowercase());
        }
        match self.mutation {
            1 => { labels.retain(|label| label != b"watched"); }
            2 => { labels.push(b"fabricated".to_vec()); }
            3 => { labels.reverse(); }
            4 => { if let Some(label) = labels.first().cloned() { labels.push(label); } }
            _ => (),
        }
        Ok(labels)
    }
}

fn context(base_height: u32) -> ProjectionContext {
    ProjectionContext { source_id: [137; 32], source_format: [139; 32],
        mapper_id: [131; 32], base_height }
}

fn input(labels: &[Vec<u8>], position: usize) -> Vec<u8> {
    let mut bytes = vec![7];
    bytes.extend_from_slice(&(labels.len() as u16).to_be_bytes());
    for label in labels {
        bytes.extend_from_slice(&(label.len() as u16).to_be_bytes());
        bytes.extend_from_slice(label);
    }
    bytes.extend_from_slice(&(position as u64).to_be_bytes());
    bytes
}

fn fixture(position: usize) -> Vec<u8> {
    let labels = if position == 3 { // One large record followed by empty mappings.
        (0..257).map(|n| format!("name-{n}").into_bytes()).collect()
    } else if position < 20 || position % 7 == 0 { Vec::new() }
    else { vec![b"watched".to_vec(), b"WATCHED".to_vec(), format!("name-{}", position % 11).into_bytes()] };
    input(&labels, position)
}

fn source_oracle(inputs: &[Vec<u8>]) -> DigestBytes {
    if inputs.is_empty() { return Sha256::digest([]).into(); }
    if inputs.len() == 1 {
        let mut bytes = vec![0];
        bytes.extend_from_slice(&inputs[0]);
        return Sha256::digest(bytes).into();
    }
    let split = 1usize << (inputs.len() - 1).ilog2();
    let mut bytes = vec![1];
    bytes.extend_from_slice(&source_oracle(&inputs[..split]));
    bytes.extend_from_slice(&source_oracle(&inputs[split..]));
    Sha256::digest(bytes).into()
}

#[test]
fn linear_projection_helpers_preserve_multilabel_replay_roots_and_original_raw_queries() {
    let mut checked = 0;
    for k in [1, 2, 4] {
        let layout = crate::ArchiveLayout::linear(k).unwrap();
        for base in [0, 2] {
            let ctx = context(base);
            let mapper = FixtureMapper { mutation: 0 };
            let mut server = ProjectionArchive::with_layout(ctx, mapper, layout).unwrap();
            let mut reference = ProjectionArchive::new(ctx, mapper).unwrap();
            let mut replay = ProjectionReplay::new(ctx, mapper).unwrap();
            assert_eq!(server.layout(), layout);
            for position in 0..65 {
                let raw = fixture(position);
                server.append(raw.clone()).unwrap();
                reference.append(raw.clone()).unwrap();
                replay.append(&raw).unwrap();
                let checkpoint = server.checkpoint(position + 1).unwrap();
                assert_eq!(checkpoint, reference.checkpoint(position + 1).unwrap());
                assert!(replay.matches(&checkpoint));
            }
            let before = server.heap_bytes();
            for old in 0..=65 {
                let checkpoint = server.checkpoint(old).unwrap();
                assert!(replay.matches(&checkpoint));
                for label in [b"watched".as_slice(), b"name-256", b"absent"] {
                    let proof = server.prove_history(old, label).unwrap();
                    assert_eq!(proof, reference.prove_history(old, label).unwrap());
                    assert!(verify_projection_history(&ctx, &checkpoint, label, &proof));
                    checked += 1;
                }
                let extension = server.prove_extension(old, 65).unwrap();
                assert_eq!(extension, reference.prove_extension(old, 65).unwrap());
                assert!(verify_projection_extension(&ctx, &checkpoint, &server.checkpoint(65).unwrap(), &extension));
            }
            assert_eq!(server.heap_bytes(), before);
        }
    }
    assert_eq!(checked, 1_188);
}

#[test]
fn raw_projection_preserves_all_historical_boundaries_and_multilabel_results() {
    for base in [0, 1, 4] {
        let mapper = FixtureMapper { mutation: 0 };
        let mut server = ProjectionArchive::new(context(base), mapper).unwrap();
        let mut replay = ProjectionReplay::new(context(base), mapper).unwrap();
        assert!(server.is_empty() && replay.is_empty());
        let mut inputs = Vec::new();
        let mut checkpoints = vec![server.checkpoint(0).unwrap()];
        let mut incidences = 0;
        for position in 0..129 {
            let raw = fixture(position);
            let labels = mapper.labels(&raw).unwrap();
            let distinct = labels.iter().collect::<BTreeSet<_>>().len();
            incidences += distinct;
            let replay_work = replay.append(&raw).unwrap();
            let work = server.append(raw.clone()).unwrap();
            inputs.push(raw);
            let count = position + 1;
            assert_eq!(server.len(), count);
            assert_eq!(replay.len(), count);
            assert_eq!(server.event_count(), count + incidences);
            assert_eq!(replay.event_count(), count + incidences);
            assert_eq!(work.events, distinct + 1);
            assert_eq!(work.distinct_labels, distinct);
            assert_eq!(work.mapper_output_labels, labels.len());
            assert_eq!(work.label_bytes, labels.iter().map(Vec::len).sum());
            assert_eq!(work.source_hash_bytes, inputs[position].len() + 1);
            assert_eq!(work.event_hash_bytes, 104 * work.events);
            assert_eq!(replay_work.event_hash_bytes, work.event_hash_bytes);
            assert!(work.event_steps as u128 <= work.event_steps_bound);
            assert!(replay_work.event_steps as u128 <= replay_work.event_steps_bound);
            assert_eq!(work.source_parent_hashes, position.trailing_ones() as usize + count.count_ones() as usize - 1);
            assert!(work.source_descriptor_bytes_bound <= (count.ilog2() as usize + 1) * std::mem::size_of::<ObjectArena<DigestBytes>>());
            assert_eq!(work.source_retained_nodes, 1 + position.trailing_ones() as usize);
            let checkpoint = server.checkpoint(count).unwrap();
            assert_eq!(checkpoint.source_root, source_oracle(&inputs));
            assert_eq!(checkpoint.index.count, count + incidences);
            assert!(replay.matches(&checkpoint));
            assert_ne!(checkpoint.digest(), checkpoints.last().unwrap().digest());
            checkpoints.push(checkpoint);
            if count <= 8 || count % 17 == 0 || count == 129 {
                let before = (server.heap_bytes(), replay.heap_bytes(), server.index.work(), replay.index.work());
                for &old_count in &[0, count / 2, count.saturating_sub(1), count] {
                    assert_eq!(server.checkpoint(old_count).unwrap(), checkpoints[old_count]);
                    assert!(replay.matches(&checkpoints[old_count]));
                    for label in [b"watched".as_slice(), b"name-0", b"name-256", b"absent"] {
                        let proof = server.prove_history(old_count, label).unwrap();
                        assert!(verify_projection_history(&context(base), &checkpoints[old_count], label, &proof));
                        let expected: Vec<_> = inputs[..old_count].iter().enumerate().filter_map(|(position, raw)| {
                            mapper.labels(raw).unwrap().iter().any(|item| item == label)
                                .then_some(RawRecordResult { position, leaf_input: raw.clone() })
                        }).collect();
                        assert_eq!(proof.records, expected);
                    }
                }
                assert_eq!((server.heap_bytes(), replay.heap_bytes(), server.index.work(), replay.index.work()), before);
            }
        }
        assert_eq!(server.records.len(), 129);
        assert_eq!(server.state.boundaries.len(), 129);
        assert_eq!(replay.state.boundaries.len(), 129);
        for (position, raw) in inputs.iter().enumerate() { assert_eq!(&server.records[position], raw); }
        assert_eq!(server.checkpoint(130), Err(ProjectionError::UnknownCheckpoint));
    }
}

#[test]
fn canonical_mapping_and_semantic_replay_detect_omissions_and_fabricated_labels() {
    let raw: Vec<_> = (0..29).map(fixture).collect();
    let mut honest = ProjectionReplay::new(context(0), FixtureMapper { mutation: 0 }).unwrap();
    for input in &raw { honest.append(input).unwrap(); }
    let checkpoint = honest.checkpoint(raw.len()).unwrap();
    for mutation in 0..5 {
        let mut publisher = ProjectionArchive::new(context(0), FixtureMapper { mutation }).unwrap();
        for input in &raw { publisher.append(input.clone()).unwrap(); }
        let proposal = publisher.checkpoint(raw.len()).unwrap();
        assert_eq!(proposal.source_root, checkpoint.source_root);
        assert_eq!(honest.matches(&proposal), !matches!(mutation, 1 | 2));
        if mutation == 1 {
            let omission = publisher.prove_history(raw.len(), b"watched").unwrap();
            assert!(omission.records.is_empty());
            // A valid hash proof under a false index is not a semantic audit.
            assert!(verify_projection_history(&context(0), &proposal, b"watched", &omission));
            assert!(!verify_projection_history(&context(0), &checkpoint, b"watched", &omission));
        }
    }
    let mut altered = checkpoint;
    altered.index.count -= 1;
    assert!(!honest.matches(&altered));
    altered = checkpoint;
    altered.source_root[0] ^= 1;
    assert!(!honest.matches(&altered));
    altered = checkpoint;
    altered.context.source_id[0] ^= 1;
    assert!(!honest.matches(&altered));
    altered = checkpoint;
    altered.context.source_format[0] ^= 1;
    assert!(!honest.matches(&altered));
    for mutation in 0..3 {
        let mut other = ProjectionReplay::new(context(0), FixtureMapper { mutation: 0 }).unwrap();
        for position in 0..raw.len() {
            if mutation == 0 && position == 5 { continue; }
            let from = if mutation == 1 && position == 5 { 4 } else { position };
            let mut bytes = raw[from].clone();
            if mutation == 2 && position == 5 { bytes.push(33); }
            other.append(&bytes).unwrap();
        }
        assert!(!other.matches(&checkpoint));
    }
}

#[test]
fn raw_history_verification_binds_outputs_and_requires_original_context() {
    let mut server = ProjectionArchive::new(context(0), FixtureMapper { mutation: 0 }).unwrap();
    for position in 0..37 { server.append(fixture(position)).unwrap(); }
    let checkpoint = server.checkpoint(37).unwrap();
    let proof = server.prove_history(37, b"watched").unwrap();
    assert!(proof.records.len() > 2);
    assert!(verify_projection_history(&context(0), &checkpoint, b"watched", &proof));
    for mutation in 0..7 {
        let mut other = proof.clone();
        match mutation {
            0 => { other.records.pop(); }
            1 => { other.records.push(other.records[0].clone()); }
            2 => { other.records.swap(0, 1); }
            3 => { other.records[0].position += 1; }
            4 => { other.records[0].leaf_input.push(9); }
            5 => { other.events.parts.iter_mut().find(|part| !part.records.is_empty()).unwrap().records[0].record.payload[0] = 0; }
            _ => { other.events.parts.pop(); }
        }
        assert!(!verify_projection_history(&context(0), &checkpoint, b"watched", &other));
    }
    assert!(!verify_projection_history(&context(0), &checkpoint, b"absent", &proof));
    let mut wrong = context(0);
    wrong.mapper_id[0] ^= 1;
    assert!(!verify_projection_history(&wrong, &checkpoint, b"watched", &proof));
    let mut wrong = checkpoint;
    wrong.source_count = 3;
    assert!(!verify_projection_history(&context(0), &wrong, b"watched", &proof));
    let empty = server.prove_history(0, b"watched").unwrap();
    assert!(verify_projection_history(&context(0), &server.checkpoint(0).unwrap(), b"watched", &empty));
    let mut wrong = server.checkpoint(0).unwrap();
    wrong.source_root[0] ^= 1;
    assert!(!verify_projection_history(&context(0), &wrong, b"watched", &empty));
}

struct FailingBackend { count: usize, fail_at: usize }
impl EventBackend for FailingBackend {
    fn len(&self) -> usize { self.count }
    fn append_event(&mut self, _: SourceRecord) -> Result<(usize, u128, usize, usize, usize), ChronicleError> {
        if self.count == self.fail_at { return Err(ChronicleError::UnknownInterval); }
        self.count += 1;
        Ok((0, 0, 0, 104, 0))
    }
    fn checkpoint(&self) -> Result<Checkpoint, ChronicleError> {
        assert_eq!(self.count, 3, "incomplete record cannot request a checkpoint");
        Err(ChronicleError::UnknownInterval)
    }
}

#[test]
fn mapping_and_partial_event_failures_cannot_publish_a_raw_checkpoint() {
    let mapper = FixtureMapper { mutation: 0 };
    let mut wrong = context(0);
    wrong.mapper_id[0] ^= 1;
    assert!(matches!(ProjectionArchive::new(wrong, mapper), Err(ProjectionError::MapperMismatch)));
    let mut server = ProjectionArchive::new(context(0), mapper).unwrap();
    let mut replay = ProjectionReplay::new(context(0), mapper).unwrap();
    let before = server.checkpoint(0).unwrap();
    for bad in [vec![], vec![7], vec![7, 0, 1]] {
        assert!(matches!(server.append(bad.clone()), Err(ProjectionError::Mapping(_))));
        assert!(matches!(replay.append(&bad), Err(ProjectionError::Mapping(_))));
        assert_eq!(server.checkpoint(0).unwrap(), before);
        assert_eq!(replay.checkpoint(0).unwrap(), before);
        assert_eq!(server.event_count(), 0);
        assert_eq!(replay.event_count(), 0);
    }
    let raw = input(&[b"a".to_vec(), b"b".to_vec()], 0);
    for fail_at in 0..=3 {
        let mut state = ProjectionState::new(context(0), mapper).unwrap();
        let mut backend = FailingBackend { count: 0, fail_at };
        assert_eq!(state.append(&mut backend, &raw), Err(ProjectionError::Index(ChronicleError::UnknownInterval)));
        assert_eq!(state.boundaries.len(), 0);
        assert_eq!(state.source.len(), 0);
        assert_eq!(backend.count, fail_at);
        assert_eq!(state.checkpoint(0), Err(ProjectionError::FailedAppend));
        assert_eq!(state.checkpoint(1), Err(ProjectionError::FailedAppend));
        assert_eq!(state.append(&mut backend, &raw), Err(ProjectionError::FailedAppend));
    }
}

#[test]
fn projection_extensions_bind_source_and_event_history_at_original_boundaries() {
    for base in [0, 1, 4] {
        let mapper = FixtureMapper { mutation: 0 };
        let mut server = ProjectionArchive::new(context(base), mapper).unwrap();
        let mut checkpoints = vec![server.checkpoint(0).unwrap()];
        for position in 0..41 {
            server.append(fixture(position)).unwrap();
            checkpoints.push(server.checkpoint(position + 1).unwrap());
        }
        let before = server.heap_bytes();
        for new_count in 0..checkpoints.len() {
            for old_count in 0..=new_count {
                let proof = server.prove_extension(old_count, new_count).unwrap();
                let old = checkpoints[old_count];
                let new = checkpoints[new_count];
                assert!(verify_projection_extension(&context(base), &old, &new, &proof));
                let mut bad = proof.clone();
                bad.source.push([1; 32]);
                assert!(!verify_projection_extension(&context(base), &old, &new, &bad));
                bad = proof.clone();
                bad.index.suffix_roots.push([1; 32]);
                assert!(!verify_projection_extension(&context(base), &old, &new, &bad));
                if old_count != 0 && old_count != new_count {
                    let mut changed = new;
                    changed.source_root[0] ^= 1;
                    assert!(!verify_projection_extension(&context(base), &old, &changed, &proof));
                    changed = new;
                    changed.index.digest[0] ^= 1;
                    assert!(!verify_projection_extension(&context(base), &old, &changed, &proof));
                }
            }
            for position in 0..new_count {
                let proof = server.prove_source_inclusion(new_count, position).unwrap();
                let checkpoint = checkpoints[new_count];
                assert!(crate::verify_source_inclusion(&SourceCheckpoint { count: new_count, root: checkpoint.source_root },
                    position, &source_leaf_digest(&fixture(position)), &proof.hashes));
            }
        }
        assert_eq!(server.heap_bytes(), before);
        let proof = server.prove_extension(3, 4).unwrap();
        let mut wrong = checkpoints[4];
        wrong.source_count = 3;
        assert!(!verify_projection_extension(&context(base), &checkpoints[3], &wrong, &proof));
        wrong = checkpoints[4];
        wrong.context.source_id[0] ^= 1;
        assert!(!verify_projection_extension(&context(base), &checkpoints[3], &wrong, &proof));
        let proof = server.prove_extension(4, 5).unwrap();
        let mut wrong = checkpoints[5];
        wrong.index.count = checkpoints[4].index.count;
        assert!(!verify_projection_extension(&context(base), &checkpoints[4], &wrong, &proof));
        assert_eq!(server.prove_extension(3, 42), Err(ProjectionError::UnknownCheckpoint));
        assert_eq!(server.prove_extension(4, 3), Err(ProjectionError::Source(SourceError::InvalidRange)));
    }
}
