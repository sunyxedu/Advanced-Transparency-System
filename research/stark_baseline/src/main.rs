//! Non-black-box baseline: prove P Poseidon2 permutations (KoalaBear, width 16) with Plonky3's uni-STARK,
//! Keccak Merkle commitments.  This is the arithmetic core of a "STARK over Merkle-tree updates" audit:
//! a real update circuit needs these permutations plus wiring constraints, so the numbers favour the baseline.
//! Adapted from p3-poseidon2-air 0.8.0 examples/prove_poseidon2_koala_bear_keccak.rs.
//! usage: stark_baseline LOG2_PERMUTATIONS MODE   (MODE: bench = blowup 2, 100 queries, 16 PoW bits; matched = blowup 8, 34 queries, arity 8)
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_koala_bear::{GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_S_BOX_DEGREE};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_poseidon2_air::{RoundConstants, VectorizedPoseidon2Air};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{prove, verify, StarkConfig};
use rand::rngs::SmallRng;
use rand::SeedableRng;
use std::time::Instant;

const WIDTH: usize = 16;
const VECTOR_LEN: usize = 1 << 3;
type Val = KoalaBear;
type Challenge = BinomialExtensionField<Val, 4>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, 2, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = p3_dft::Radix2DitParallel<KoalaBear>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let logp: usize = a[1].parse().unwrap(); let mode = a.get(2).map(|s| s.as_str()).unwrap_or("bench");
    let perms = 1usize << logp;
    let u64_hash = U64Hash::new(KeccakF {}); let field_hash = FieldHash::new(u64_hash); let compress = MyCompress::new(u64_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress, 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let challenger = Challenger::from_hasher(vec![], ByteHash {});
    let mut rng = SmallRng::seed_from_u64(1);
    let constants = RoundConstants::from_rng(&mut rng);
    let air: VectorizedPoseidon2Air<Val, GenericPoseidon2LinearLayersKoalaBear, WIDTH, { KOALABEAR_S_BOX_DEGREE }, 0, { KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS }, { KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16 }, VECTOR_LEN> = VectorizedPoseidon2Air::new(constants);
    let mut fri = FriParameters::new_benchmark(challenge_mmcs);
    if mode == "matched" { fri.log_blowup = 3; fri.num_queries = 34; fri.max_log_arity = 3; fri.query_proof_of_work_bits = 0; }
    let (blow, nq, bits) = (fri.log_blowup, fri.num_queries, fri.conjectured_soundness_bits());
    let t0 = Instant::now();
    let trace = air.generate_vectorized_trace_rows(perms, fri.log_blowup);
    let (rows, cols) = (perms / VECTOR_LEN, trace.values.len() / (perms / VECTOR_LEN));
    let tgen = t0.elapsed().as_secs_f64();
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri);
    let config = MyConfig::new(pcs, challenger);
    let t1 = Instant::now();
    let proof = prove(&config, &air, trace, &[]).unwrap();
    let tprove = t1.elapsed().as_secs_f64();
    let bytes = postcard::to_allocvec(&proof).unwrap().len();
    let t2 = Instant::now();
    let ok = verify(&config, &air, &proof, &[]).is_ok();
    let tver = t2.elapsed().as_secs_f64();
    println!("{{\"permutations\":{},\"mode\":\"{}\",\"log_blowup\":{},\"queries\":{},\"conjectured_bits\":{},\"trace_rows\":{},\"trace_cols\":{},\"trace_cells_per_permutation\":{},\"committed_cells_per_permutation\":{},\"threads\":{},\"trace_gen_s\":{:.3},\"prove_s\":{:.3},\"prove_us_per_permutation\":{:.2},\"proof_bytes\":{},\"verify_ms\":{:.2},\"verified\":{}}}",
        perms, mode, blow, nq, bits, rows, cols, cols / VECTOR_LEN, (cols / VECTOR_LEN) << blow, std::env::var("RAYON_NUM_THREADS").unwrap_or("all".into()), tgen, tprove, (tgen + tprove) * 1e6 / perms as f64, bytes, tver * 1e3, ok);
}
