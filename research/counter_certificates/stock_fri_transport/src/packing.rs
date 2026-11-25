use anyhow::{ensure, Context, Result};
use risc0_zkp::field::baby_bear::P;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Packing {
    Words,
    Bits,
    Radix,
}

impl Packing {
    pub const ALL: [Self; 3] = [Self::Words, Self::Bits, Self::Radix];
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "words" => Self::Words,
            "bits" => Self::Bits,
            "radix" => Self::Radix,
            _ => anyhow::bail!("unknown native field packing"),
        })
    }

    pub fn pack(self, digits: &[u32]) -> Result<Vec<u8>> {
        ensure!(
            digits.iter().all(|&n| n < P),
            "non-field word in Poseidon2 source seal"
        );
        match self {
            Self::Words => Ok(digits.iter().flat_map(|w| w.to_le_bytes()).collect()),
            Self::Bits => {
                let mut out = Vec::new();
                let (mut state, mut n) = (0u64, 0usize);
                for &w in digits {
                    state |= u64::from(w) << n;
                    n += 31;
                    while n >= 8 {
                        out.push(state as u8);
                        state >>= 8;
                        n -= 8;
                    }
                }
                if n != 0 {
                    out.push(state as u8);
                }
                Ok(out)
            }
            Self::Radix => {
                const UNIT: u64 = 1 << 21;
                let mut state = u64::from(P) * UNIT;
                let mut out = Vec::new();
                for &w in digits.iter().rev() {
                    while state >= 256 * UNIT {
                        out.push(state as u8);
                        state >>= 8;
                    }
                    state = state * u64::from(P) + u64::from(w);
                }
                out.reverse();
                let mut packet = state.to_le_bytes().to_vec();
                packet.extend(out);
                Ok(packet)
            }
        }
    }

    pub fn unpack(self, wire: &[u8], count: usize) -> Result<Vec<u32>> {
        let words = match self {
            Self::Words => {
                ensure!(
                    count.checked_mul(4) == Some(wire.len()),
                    "inconsistent native word extent"
                );
                wire.chunks_exact(4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                    .collect()
            }
            Self::Bits => {
                ensure!(
                    count
                        .checked_mul(31)
                        .context("field extent overflow")?
                        .div_ceil(8)
                        == wire.len(),
                    "inconsistent 31-bit field extent"
                );
                let mut out = Vec::with_capacity(count);
                let (mut state, mut n) = (0u64, 0usize);
                for &byte in wire {
                    state |= u64::from(byte) << n;
                    n += 8;
                    if n >= 31 {
                        out.push((state & 0x7fff_ffff) as u32);
                        state >>= 31;
                        n -= 31;
                    }
                }
                ensure!(
                    state == 0 && out.len() == count,
                    "noncanonical 31-bit field stream"
                );
                out
            }
            Self::Radix => {
                const L: u64 = (P as u64) * (1 << 21);
                let (head, body) = wire.split_at_checked(8).context("missing radix state")?;
                // At this normalization each decoded word consumes three or four bytes.
                ensure!(
                    count.checked_mul(3).context("field extent overflow")? <= body.len(),
                    "impossible radix field count"
                );
                let mut state = u64::from_le_bytes(head.try_into()?);
                ensure!((L..256 * L).contains(&state), "invalid radix state");
                let mut it = body.iter();
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    out.push((state % u64::from(P)) as u32);
                    state /= u64::from(P);
                    while state < L {
                        state = state * 256 + u64::from(*it.next().context("short radix stream")?);
                    }
                }
                ensure!(
                    state == L && it.next().is_none(),
                    "noncanonical radix termination"
                );
                out
            }
        };
        ensure!(words.iter().all(|&w| w < P), "invalid decoded field word");
        Ok(words)
    }
}
