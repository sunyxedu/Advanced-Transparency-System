//! Independent native Poseidon2 inputs evaluated in parallel CPU lanes.
use crate::native::{field, Hash};
use anyhow::{ensure, Result};
use risc0_zkp::core::digest::Digest;
use risc0_zkp::field::baby_bear::P;

pub fn rows(inputs: &[&[u32]], hash: &Hash, packed: bool) -> Result<Vec<Digest>> {
    let size = inputs.first().map_or(0, |row| row.len());
    ensure!(
        inputs
            .iter()
            .all(|r| r.len() == size && r.iter().all(|&w| w < P)),
        "invalid batched hash rows"
    );
    #[cfg(target_arch = "x86_64")]
    if packed && std::arch::is_x86_feature_detected!("avx2") {
        return Ok(inputs
            .chunks(8)
            .flat_map(|block| {
                // The runtime feature check covers every AVX2 call in this block.
                unsafe { x86::hash_block(block) }
                    .into_iter()
                    .take(block.len())
            })
            .collect());
    }
    let _ = packed;
    inputs
        .iter()
        .map(|r| Ok(*hash.hash_elem_slice(&field(r)?)))
        .collect()
}

pub fn pairs(inputs: &[(Digest, Digest)], hash: &Hash, packed: bool) -> Result<Vec<Digest>> {
    if !packed {
        return Ok(inputs.iter().map(|(a, b)| *hash.hash_pair(a, b)).collect());
    }
    let words: Vec<[u32; 16]> = inputs
        .iter()
        .map(|(a, b)| {
            let mut pair = [0; 16];
            pair[..8].copy_from_slice(a.as_words());
            pair[8..].copy_from_slice(b.as_words());
            pair
        })
        .collect();
    let slices: Vec<_> = words.iter().map(|pair| pair.as_slice()).collect();
    rows(&slices, hash, true)
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use risc0_zkp::core::hash::poseidon2::{
        CELLS, CELLS_RATE, M_INT_DIAG_HZN, ROUNDS_HALF_FULL, ROUNDS_PARTIAL, ROUND_CONSTANTS,
    };
    use std::arch::x86_64::*;

    type V = __m256i;

    #[inline(always)]
    unsafe fn broadcast(value: u32) -> V {
        _mm256_set1_epi32(value as i32)
    }

    #[inline(always)]
    unsafe fn reduce(value: V) -> V {
        _mm256_min_epu32(value, _mm256_sub_epi32(value, broadcast(P)))
    }

    #[inline(always)]
    unsafe fn add(a: V, b: V) -> V {
        reduce(_mm256_add_epi32(a, b))
    }

    // Montgomery REDC at R = 2^32 for the four even product lanes. P^-1 mod R
    // is 0x88000001. All operands are reduced, so the 64-bit sum fits.
    #[inline(always)]
    unsafe fn montgomery_high(product: V) -> V {
        let correction = _mm256_mullo_epi32(product, broadcast(0x77ff_ffff));
        let adjusted = _mm256_add_epi64(product, _mm256_mul_epu32(correction, broadcast(P)));
        _mm256_srli_epi64::<32>(adjusted)
    }

    #[inline(always)]
    unsafe fn mul(a: V, b: V) -> V {
        let even = montgomery_high(_mm256_mul_epu32(a, b));
        let odd = montgomery_high(_mm256_mul_epu32(
            _mm256_srli_epi64::<32>(a),
            _mm256_srli_epi64::<32>(b),
        ));
        reduce(_mm256_or_si256(even, _mm256_slli_epi64::<32>(odd)))
    }

    #[inline(always)]
    unsafe fn seventh(x: V) -> V {
        let square = mul(x, x);
        let fourth = mul(square, square);
        mul(mul(fourth, square), x)
    }

    #[inline(always)]
    unsafe fn external(cells: &mut [V; CELLS]) {
        let mut sums = [_mm256_setzero_si256(); 4];
        for chunk in cells.chunks_exact_mut(4) {
            let a = add(chunk[0], chunk[1]);
            let b = add(chunk[2], chunk[3]);
            let c = add(add(chunk[1], chunk[1]), b);
            let d = add(add(chunk[3], chunk[3]), a);
            let twice_b = add(b, b);
            let twice_a = add(a, a);
            let e = add(add(twice_b, twice_b), d);
            let f = add(add(twice_a, twice_a), c);
            chunk.copy_from_slice(&[add(d, f), f, add(c, e), e]);
            for i in 0..4 {
                sums[i] = add(sums[i], chunk[i]);
            }
        }
        for (i, x) in cells.iter_mut().enumerate() {
            *x = add(*x, sums[i % 4]);
        }
    }

    #[inline(always)]
    unsafe fn permute(cells: &mut [V; CELLS]) {
        external(cells);
        for round in 0..2 * ROUNDS_HALF_FULL + ROUNDS_PARTIAL {
            let offset = CELLS * round;
            if (ROUNDS_HALF_FULL..ROUNDS_HALF_FULL + ROUNDS_PARTIAL).contains(&round) {
                cells[0] = seventh(add(
                    cells[0],
                    broadcast(ROUND_CONSTANTS[offset].as_u32_montgomery()),
                ));
                let mut sum = _mm256_setzero_si256();
                for &x in cells.iter() {
                    sum = add(sum, x);
                }
                for (i, x) in cells.iter_mut().enumerate() {
                    *x = add(
                        sum,
                        mul(*x, broadcast(M_INT_DIAG_HZN[i].as_u32_montgomery())),
                    );
                }
            } else {
                for (i, x) in cells.iter_mut().enumerate() {
                    *x = seventh(add(
                        *x,
                        broadcast(ROUND_CONSTANTS[offset + i].as_u32_montgomery()),
                    ));
                }
                external(cells);
            }
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn hash_block(rows: &[&[u32]]) -> [Digest; 8] {
        let width = rows[0].len();
        let mut cells = [_mm256_setzero_si256(); CELLS];
        for chunk in 0..width.div_ceil(CELLS_RATE).max(1) {
            for (j, cell) in cells[..CELLS_RATE].iter_mut().enumerate() {
                let col = CELLS_RATE * chunk + j;
                let mut lanes = [0u32; 8];
                if col < width {
                    for (k, row) in rows.iter().enumerate() {
                        lanes[k] = row[col];
                    }
                }
                *cell = _mm256_loadu_si256(lanes.as_ptr().cast());
            }
            permute(&mut cells);
        }
        let mut out = [[0u32; 8]; 8];
        for (i, &x) in cells[..8].iter().enumerate() {
            let mut lanes = [0u32; 8];
            _mm256_storeu_si256(lanes.as_mut_ptr().cast(), x);
            for (j, w) in lanes.into_iter().enumerate() {
                out[j][i] = w;
            }
        }
        out.map(Digest::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_to_the_registered_hash_at_all_source_widths_and_lane_counts() {
        let hash = crate::native::suite();
        for n in [0, 1, 8, 12, 15, 16, 17, 23, 33, 64, 128, 129] {
            let mut rng = 0x52bd309fu32;
            let data: Vec<Vec<_>> = (0..20)
                .map(|r| {
                    (0..n)
                        .map(|j| {
                            rng ^= rng << 13;
                            rng ^= rng >> 17;
                            rng ^= rng << 5;
                            match (r + j) % 13 {
                                0 => 0,
                                1 => P - 1,
                                _ => rng % P,
                            }
                        })
                        .collect()
                })
                .collect();
            let refs: Vec<_> = data.iter().map(Vec::as_slice).collect();
            let reference = rows(&refs, hash.hashfn.as_ref(), false).unwrap();
            for k in 0..=refs.len() {
                assert_eq!(
                    rows(&refs[..k], hash.hashfn.as_ref(), true).unwrap(),
                    reference[..k]
                );
            }
        }
    }
}
