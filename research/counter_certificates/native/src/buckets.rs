/// Public parameters for a strongly universal family on four u64 key limbs.
/// Vector multiply-shift: Thorup, https://arxiv.org/pdf/1504.06804, Section 3.4.
/// The performance analysis requires independently uniform parameters sampled
/// AFTER each interval's input is fixed. These are not secret authentication keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BucketSeed {
    pub coefficients: [u128; 4],
    pub offset: u128,
}

impl BucketSeed {
    pub fn encode(self) -> [u8; 80] {
        let mut result = [0; 80];
        for (chunk, value) in result.chunks_exact_mut(16)
            .zip(self.coefficients.into_iter().chain(std::iter::once(self.offset))) {
            chunk.copy_from_slice(&value.to_be_bytes());
        }
        result
    }

    pub fn decode(bytes: [u8; 80]) -> Self {
        let mut values = bytes.chunks_exact(16).map(|chunk| u128::from_be_bytes(chunk.try_into().unwrap()));
        Self { coefficients: std::array::from_fn(|_| values.next().unwrap()), offset: values.next().unwrap() }
    }

    /// MSB_s(b + sum a_i*x_i mod 2^128), for buckets=2^s and s<=64.
    /// Taking the low bits instead would NOT have the claimed property.
    pub fn bucket(self, key: &[u8; 32], buckets: usize) -> Option<usize> {
        if !buckets.is_power_of_two() { return None; }
        let bits = buckets.trailing_zeros();
        if bits > 64 { return None; }
        if bits == 0 { return Some(0); }
        let mut value = self.offset;
        for (coefficient, chunk) in self.coefficients.iter().zip(key.chunks_exact(8)) {
            let limb = u64::from_be_bytes(chunk.try_into().unwrap()) as u128;
            value = value.wrapping_add(coefficient.wrapping_mul(limb));
        }
        Some((value >> (128 - bits)) as usize)
    }
}

pub fn bucket_count(distinct: usize) -> Option<usize> {
    distinct.checked_mul(16)?.max(1).checked_next_power_of_two()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiply_add_high_bits_are_exactly_pairwise_independent_in_small_domains() {
        // Exhaust every seed and every distinct pair in the 2-limb, 2-bit-word
        // version of the family. This checks the algebra; the unbounded proof
        // is separate, and this is not a statistical cryptographic test.
        for output_bits in [1, 2] {
            let buckets = 1usize << output_bits;
            let mut joint = vec![0usize; 16 * 16 * buckets * buckets];
            for a0 in 0..16usize {
                for a1 in 0..16usize {
                    for offset in 0..16usize {
                        let values: Vec<_> = (0..16).map(|key| {
                            ((a0 * (key & 3) + a1 * (key >> 2) + offset) & 15) >> (4 - output_bits)
                        }).collect();
                        for x in 0..16 {
                            for y in 0..16 {
                                joint[((x * 16 + y) * buckets + values[x]) * buckets + values[y]] += 1;
                            }
                        }
                    }
                }
            }
            for x in 0..16 {
                for y in 0..16 {
                    if x == y { continue; }
                    let start = (x * 16 + y) * buckets * buckets;
                    assert!(joint[start..start + buckets * buckets].iter().all(|&count| count == 4096 / (buckets * buckets)));
                }
            }
        }
    }

    #[test]
    fn bucket_seed_encoding_high_bits_and_native_ranges_are_exact() {
        let seed = BucketSeed { coefficients: [u128::MAX, 1 << 127, 0x123456789abcdef0011223344556677, 19],
            offset: 0x0123456789abcdef0011223344556677 };
        assert_eq!(BucketSeed::decode(seed.encode()), seed);
        let key = [0xff; 32];
        // Independent arbitrary-precision integer fixture: sum each coefficient
        // times 2^64-1, add offset, mask to 128 bits. The result is
        // 0x8011223344556688ffffffffffffffee; take its 16 most significant bits.
        assert_eq!(seed.bucket(&key, 65536), Some(32785));
        assert_eq!(seed.bucket(&key, 1), Some(0));
        assert_eq!(seed.bucket(&key, 0), None);
        assert_eq!(seed.bucket(&key, 3), None);
        for bits in 0..usize::BITS {
            let buckets = 1usize << bits;
            assert!(seed.bucket(&key, buckets).unwrap() < buckets);
        }
        for distinct in 1..=65536 {
            let count = bucket_count(distinct).unwrap();
            assert!(count >= 16 * distinct && count < 32 * distinct && count.is_power_of_two());
        }
        assert_eq!(bucket_count(0), Some(1));
        assert_eq!(bucket_count(usize::MAX), None);
    }
}
