//! Standard-hash-in-circuit baseline: prove H Keccak-f[1600] permutations with Plonky3's Keccak AIR over Goldilocks.
//! A SHA-3 Merkle-update audit proved by a STARK needs at least this much (one permutation per tree node).
//! Adapted from p3-keccak-air 0.8.0 examples/prove_goldilocks_keccak.rs.
//! usage: keccak HASHES MODE   (MODE: bench = blowup 2, 100 queries, 16 PoW bits; matched = blowup 8, 34 queries, arity 8)
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_keccak_air::{generate_trace_rows, KeccakAir, NUM_KECCAK_COLS, NUM_ROUNDS};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{prove, verify, StarkConfig};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};
use std::time::Instant;

type Val = Goldilocks;
type Challenge = BinomialExtensionField<Val, 2>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, 2, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Dft = Radix2DitParallel<Val>;
type Challenger = SerializingChallenger64<Val, HashChallenger<u8, ByteHash, 32>>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let hashes: usize = a[1].parse().unwrap(); let mode = a.get(2).map(|s| s.as_str()).unwrap_or("bench");
    let u64_hash = U64Hash::new(KeccakF {}); let field_hash = FieldHash::new(u64_hash); let compress = MyCompress::new(u64_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress, 3);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let challenger = Challenger::from_hasher(vec![], ByteHash {});
    let mut fri = FriParameters::new_benchmark(challenge_mmcs);
    if mode == "matched" { fri.log_blowup = 3; fri.num_queries = 34; fri.max_log_arity = 3; fri.query_proof_of_work_bits = 0; }
    let (blow, nq, bits) = (fri.log_blowup, fri.num_queries, fri.conjectured_soundness_bits());
    let mut rng = SmallRng::seed_from_u64(1);
    let inputs = (0..hashes).map(|_| rng.random()).collect::<Vec<_>>();
    let t0 = Instant::now();
    let trace = generate_trace_rows::<Val>(inputs, fri.log_blowup);
    let tgen = t0.elapsed().as_secs_f64();
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri);
    let config = MyConfig::new(pcs, challenger);
    let t1 = Instant::now();
    let proof = prove(&config, &KeccakAir {}, trace, &[]).unwrap();
    let tprove = t1.elapsed().as_secs_f64();
    let bytes = postcard::to_allocvec(&proof).unwrap().len();
    let t2 = Instant::now();
    let ok = verify(&config, &KeccakAir {}, &proof, &[]).is_ok();
    let tver = t2.elapsed().as_secs_f64();
    println!("{{\"keccak_permutations\":{},\"mode\":\"{}\",\"log_blowup\":{},\"queries\":{},\"conjectured_bits\":{},\"trace_cells_per_permutation\":{},\"committed_cells_per_permutation\":{},\"threads\":\"{}\",\"trace_gen_s\":{:.3},\"prove_s\":{:.3},\"prove_us_per_permutation\":{:.2},\"proof_bytes\":{},\"verify_ms\":{:.2},\"verified\":{}}}",
        hashes, mode, blow, nq, bits, NUM_KECCAK_COLS * NUM_ROUNDS, (NUM_KECCAK_COLS * NUM_ROUNDS) << blow, std::env::var("RAYON_NUM_THREADS").unwrap_or("all".into()), tgen, tprove, (tgen + tprove) * 1e6 / hashes as f64, bytes, tver * 1e3, ok);
}
