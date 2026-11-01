use super::*;
use sha2::{Digest,Sha256};

const CONTEXT: Hash = [0x71;32];
fn key(i: usize) -> Hash { Sha256::digest((i as u64).to_be_bytes()).into() }
fn number(i: usize) -> Hash { let mut k = [0;32]; k[..8].copy_from_slice(&(i as u64).to_le_bytes()); k }
fn fixture(draw: SharedSeedDraw) -> Option<SharedSeedCoefficient> {
    let (role,attempt,index) = match draw { SharedSeedDraw::Primary { attempt } => (0,attempt,0),
        SharedSeedDraw::Secondary { attempt,index } => (1,attempt,index) };
    let mut h = Sha256::new(); h.update(b"deterministic fixture, not validated randomness");
    for n in [role,attempt,index] { h.update((n as u64).to_le_bytes()); }
    let bytes: Hash = h.finalize().into();
    let mut words = std::array::from_fn(|i| u64::from_le_bytes(bytes[8*i..8*i+8].try_into().unwrap()));
    words[0] |= 1; Some(words)
}
fn entries(d: usize) -> Vec<SharedSeedEntry> { (0..d).map(|i| SharedSeedEntry { key:key(i),position:17*i }).collect() }
fn build(d: usize) -> SharedSeedTable {
    SharedSeedTable::build(CONTEXT,17*d+1,&entries(d),SharedSeedLimits::lifetime(1,128).unwrap(),fixture).unwrap().0
}

#[test]
fn shared_seed_full_width_arithmetic_matches_bit_serial_multiplication() {
    // Independent bit-serial multiplication with explicit carry propagation.
    for i in 0..97 {
        let input = key(i); let a = fixture(SharedSeedDraw::Primary { attempt:i }).unwrap();
        let mut shifted = a; let mut expected = [0u64;4];
        for bit in 0..256 {
            if (input[bit/8] >> (bit%8))&1 != 0 {
                let mut carry = false;
                for j in 0..4 {
                    let (sum,c1) = expected[j].overflowing_add(shifted[j]);
                    let (sum,c2) = sum.overflowing_add(u64::from(carry));
                    expected[j] = sum; carry = c1 || c2;
                }
            }
            for j in (0..4).rev() { shifted[j] = (shifted[j] << 1)|if j > 0 { shifted[j-1] >> 63 } else { 0 }; }
        }
        assert_eq!(multiplied(input,a),expected);
        for r in 0..=64 { assert_eq!(shared_seed_hash(input,a,r),Some(if r == 0 { 0 } else { (expected[3] >> (64-r)) as usize })); }
    }
    assert_eq!(shared_seed_hash([0;32],[0;4],0),None);
    assert_eq!(shared_seed_hash([0;32],[1,0,0,0],65),None);
    let mut high = [0;32]; high[31] = 128;
    assert_eq!(shared_seed_hash(high,[1,0,0,0],1),Some(1));
    assert_eq!(shared_seed_hash([0;32],[1,0,0,0],1),Some(0));
}

#[test]
fn shared_seed_owned_replay_detached_queries_and_encoded_owners() {
    let mut outcomes = [0usize;4];
    for d in (1..=65).chain([127,256,513,1025]) {
        let own = entries(d); let table = build(d); let descriptor = table.descriptor();
        assert_eq!(replay_shared_seed(CONTEXT,17*d+1,&own,&table.recipe()).unwrap().0,descriptor);
        let memory = table.memory(); assert!(memory.heap_bytes >= memory.select_heap_bytes);
        let SharedSeedDescriptor::Large(root) = descriptor else {
            assert!(d <= 4); assert_eq!(memory.pool_coefficients,0); outcomes[0] += 1; continue;
        };
        assert!(root.occupied.bit_len <= 24*d);
        assert!(root.selector.bit_len <= 8*d.next_power_of_two()+1);
        assert!(root.pool_count <= 4+log(d) as usize);
        for i in 0..d+67 {
            let query = key(i); let proof = table.prove_evaluation(query).unwrap();
            let (answer,_) = verify_shared_seed_evaluation(CONTEXT,root,query,&proof).unwrap();
            assert_eq!(table.evaluate(query),Some(answer));
            assert!(verify_shared_seed_evaluation([0;32],root,query,&proof).is_none());
            if i < d { assert!(answer.1); }
            if let (Some(slot),true) = answer {
                let (position,work) = table.owner(slot,|p| {
                    if p%17 != 0 { None } else { own.get(p/17).map(|e| e.key) }
                }).unwrap();
                assert!(work.forward_evaluations <= log(d+1) as usize);
                let owner = key(position/17);
                assert_eq!(table.evaluate(owner),Some(answer));
                assert_eq!(verify_shared_seed_collision(CONTEXT,root,query,owner,&proof),i >= d);
                outcomes[1] += 1;
            } else { outcomes[if answer.0.is_none() { 2 } else { 3 }] += 1; }
            let mut bad = proof.clone(); bad.capacity[0].prefix_ones += 1;
            assert!(verify_shared_seed_evaluation(CONTEXT,root,query,&bad).is_none());
            let mut bad = proof.clone(); bad.capacity[0].position = usize::MAX;
            assert!(verify_shared_seed_evaluation(CONTEXT,root,query,&bad).is_none());
            let mut bad = proof.clone(); bad.capacity[0].siblings.push([0;32]);
            assert!(verify_shared_seed_evaluation(CONTEXT,root,query,&bad).is_none());
            if let Some(o) = &proof.occupied {
                let mut bad = proof.clone(); bad.occupied.as_mut().unwrap().words[(o.position%256)/64] ^= 1 << (o.position%64);
                assert!(verify_shared_seed_evaluation(CONTEXT,root,query,&bad).is_none());
            }
            if proof.secondary.is_some() {
                let mut bad = proof.clone(); bad.secondary.as_mut().unwrap().coefficient[3] ^= 1;
                assert!(verify_shared_seed_evaluation(CONTEXT,root,query,&bad).is_none());
            }
        }
    }
    assert!(outcomes.iter().all(|&n| n > 0),"{outcomes:?}");
}

#[test]
fn shared_seed_real_caps_failure_ledger_and_unary_recovery() {
    let own: Vec<_> = (0..8).map(|i| SharedSeedEntry { key:number(i),position:i }).collect();
    let limits = SharedSeedLimits { primary:1,pools:1 };
    let fail = SharedSeedTable::build(CONTEXT,8,&own,limits,|_| Some([1,0,0,0])).unwrap_err();
    assert_eq!(fail.error,SharedSeedError::PrimaryLimit); assert_eq!(fail.work.rejected_primary_profiles,1);
    let fail = SharedSeedTable::build(CONTEXT,8,&own,limits,|draw| Some(match draw {
        SharedSeedDraw::Primary { .. } => [1,0,0,41 << 56],_ => [1,0,0,0]
    })).unwrap_err();
    assert_eq!(fail.error,SharedSeedError::PoolLimit); assert_eq!(fail.work.rejected_pool_limits,1);
    for coefficient in [None,Some([0;4])] {
        let fail = SharedSeedTable::build(CONTEXT,8,&own,limits,|_| coefficient).unwrap_err();
        assert_eq!(fail.error,SharedSeedError::Coefficient); assert_eq!(fail.work.coefficient_requests,1);
        assert_eq!(fail.work.coefficient_draws,usize::from(coefficient.is_some()));
    }
    // 2,048 pairs whose low difference is invisible to the first 15 hashes.
    let own: Vec<_> = (0..4096).map(|i| {
        let n = ((i/2) << 20)|(i%2);
        let mut k = [0;32]; k[28..].copy_from_slice(&(n as u32).to_le_bytes());
        SharedSeedEntry { key:k,position:i }
    }).collect();
    let sampler = |draw| Some(match draw {
        SharedSeedDraw::Primary { .. } => [1,0,0,0],
        SharedSeedDraw::Secondary { attempt:0,index } if index < 15 => [1,0,0,0],
        _ => [(1 << 31)+1,0,0,0],
    });
    let fail = SharedSeedTable::build(CONTEXT,4096,&own,limits,sampler).unwrap_err();
    assert_eq!(fail.error,SharedSeedError::PoolLimit); assert_eq!(fail.work.rejected_unary_caps,1);
    let (table,work) = SharedSeedTable::build(CONTEXT,4096,&own,SharedSeedLimits { primary:1,pools:2 },sampler).unwrap();
    assert_eq!(work.rejected_unary_caps,1); assert_eq!(work.pool_trials,2);
    assert_eq!(replay_shared_seed(CONTEXT,4096,&own,&table.recipe()).unwrap().0,table.descriptor());
}

#[test]
fn shared_seed_replay_rejects_bad_recipes_and_accepts_bounded_nonminimal_selectors() {
    let table = build(65); let own = entries(65); let recipe = table.recipe();
    let SharedSeedRecipe::Large { primary,pool,selector_bits,selector_words } = recipe.clone() else { unreachable!() };
    assert!(!pool.is_empty());
    let mut failures = vec![SharedSeedRecipe::Small];
    failures.push(SharedSeedRecipe::Large { primary:[0;4],pool:pool.clone(),selector_bits,selector_words:selector_words.clone() });
    failures.push(SharedSeedRecipe::Large { primary,pool:vec![],selector_bits,selector_words:selector_words.clone() });
    let mut extra = pool.clone(); extra.push([1,0,0,0]);
    failures.push(SharedSeedRecipe::Large { primary,pool:extra,selector_bits,selector_words:selector_words.clone() });
    let mut words = selector_words.clone(); words[0] &= !1;
    failures.push(SharedSeedRecipe::Large { primary,pool:pool.clone(),selector_bits,selector_words:words });
    failures.push(SharedSeedRecipe::Large { primary,pool,selector_bits:usize::MAX,selector_words });
    for bad in failures { assert!(replay_shared_seed(CONTEXT,17*65+1,&own,&bad).is_err()); }
    let mut bad = own.clone(); bad[1].position = 0;
    assert!(replay_shared_seed(CONTEXT,17*65+1,&bad,&recipe).is_err());
    let mut bad = own.clone(); bad[1].key = bad[0].key;
    assert!(replay_shared_seed(CONTEXT,17*65+1,&bad,&recipe).is_err());
    // All nontrivial buckets use the second copy of the very same coefficient.
    let own: Vec<_> = (0..8).map(|i| SharedSeedEntry { key:number(i),position:i }).collect();
    let (table,_) = SharedSeedTable::build(CONTEXT,8,&own,SharedSeedLimits { primary:1,pools:1 },|draw| Some(match draw {
        SharedSeedDraw::Primary { .. } => [1,0,0,41 << 56],_ => [1,0,0,65 << 56]
    })).unwrap();
    let SharedSeedRecipe::Large { primary,pool,.. } = table.recipe() else { unreachable!() };
    assert_eq!(pool.len(),1);
    let mut counts = [0;8]; for e in &own { counts[shared_seed_hash(e.key,primary,3).unwrap()] += 1; }
    let mut word = 1u64; let mut pos = 0;
    for n in counts { pos += 1+usize::from(n>1); word |= 1 << pos; }
    let alternative = SharedSeedRecipe::Large { primary,pool:vec![pool[0],pool[0]],selector_bits:pos+1,selector_words:vec![word] };
    assert_ne!(replay_shared_seed(CONTEXT,8,&own,&alternative).unwrap().0,table.descriptor());
    for ordinal in [1,2,3,7,8,1024,usize::MAX] {
        let cap = SharedSeedLimits::lifetime(ordinal,128).unwrap();
        assert_eq!(cap.primary,130+2*(usize::BITS-ordinal.leading_zeros()) as usize);
    }
    assert!(SharedSeedLimits::lifetime(0,128).is_none());
    assert!(SharedSeedLimits::lifetime(1,usize::MAX).is_none());
}
