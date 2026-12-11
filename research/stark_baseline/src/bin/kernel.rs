//! Commitment kernel on Goldilocks with Plonky3 primitives: low-degree extension (blowup 8) of a W x 2^h matrix
//! followed by a Keccak Merkle commitment to its rows.  Used to see how far the fold-path prototype's own
//! kernel (same job, hand-written field/NTT, SHA-256) is from an optimised implementation.
//! usage: kernel LOG2_ROWS WIDTH
use p3_commit::Mmcs;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::Field;
use p3_goldilocks::Goldilocks;
use p3_keccak::KeccakF;
use p3_matrix::bitrev::BitReversibleMatrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use rand::rngs::SmallRng;
use rand::SeedableRng;
use std::time::Instant;

type Val = Goldilocks;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, 2, 4>;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (h, w): (usize, usize) = (a[1].parse().unwrap(), a[2].parse().unwrap());
    let u64_hash = U64Hash::new(KeccakF {});
    let mmcs = ValMmcs::new(FieldHash::new(u64_hash), MyCompress::new(u64_hash), 0);
    let mut rng = SmallRng::seed_from_u64(7);
    let mat = RowMajorMatrix::<Val>::rand(&mut rng, 1 << h, w);
    let dft = Radix2DitParallel::<Val>::default();
    let t0 = Instant::now();
    let lde = dft.coset_lde_batch(mat, 3, Val::GENERATOR).bit_reverse_rows().to_row_major_matrix();
    let t_lde = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let (root, _data) = mmcs.commit_matrix(lde);
    let t_commit = t1.elapsed().as_secs_f64();
    std::hint::black_box(root);
    let cells = (w << (h + 3)) as f64;
    println!("{{\"impl\":\"plonky3-0.8.0\",\"log_rows\":{},\"width\":{},\"lde_cells\":{},\"threads\":\"{}\",\"lde_s\":{:.4},\"merkle_s\":{:.4},\"ns_per_lde_cell\":{:.3}}}",
        h, w, cells as u64, std::env::var("RAYON_NUM_THREADS").unwrap_or("all".into()), t_lde, t_commit, (t_lde + t_commit) * 1e9 / cells);
}
