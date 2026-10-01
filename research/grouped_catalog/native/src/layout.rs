use std::num::NonZeroU32;

/// Untrusted helper layout only: canonical roots, proofs and replay are unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ArchiveLayout {
    /// O(n log log n) auxiliary units, O(u + log^2 t) historical prover work.
    #[default]
    Fast,
    /// O_k(n) auxiliary units, O_k(u + log^(2+1/k) t) historical prover work.
    /// k is a fixed positive integer; the constants depend on k.
    Linear { inverse_epsilon: NonZeroU32 },
}

impl ArchiveLayout {
    pub fn linear(inverse_epsilon: u32) -> Option<Self> {
        NonZeroU32::new(inverse_epsilon).map(|inverse_epsilon| Self::Linear { inverse_epsilon })
    }

    fn band(self, height: u32) -> (u32, u32, u32) {
        let j = height.ilog2();
        let offset = height - (1u32 << j);
        let stride = match self {
            Self::Fast => 1,
            Self::Linear { inverse_epsilon } => j.div_ceil(inverse_epsilon.get()).max(1),
        };
        (j, offset, stride)
    }

    pub fn rows(self, height: u32) -> u32 {
        if height == 0 { return 0; }
        match self {
            Self::Fast => 1 + height.trailing_zeros(),
            Self::Linear { .. } => {
                let (j, offset, stride) = self.band(height);
                if offset == 0 { j.max(1) } else { 1 + offset.trailing_zeros() / stride }
            }
        }
    }

    pub fn jump_bits(self, height: u32, row: u32) -> Option<u32> {
        if row >= self.rows(height) { return None; }
        let exponent = match self {
            Self::Fast => row,
            Self::Linear { .. } => {
                let (_, offset, stride) = self.band(height);
                if offset == 0 { row } else { row * stride }
            }
        };
        Some(1u32 << exponent)
    }

    /// Constant-work choice of the largest available jump that does not pass target.
    pub fn step(self, height: u32, target: u32) -> Option<(u32, u32)> {
        if target >= height { return None; }
        let remaining_log = (height - target).ilog2();
        let row = match self {
            Self::Fast => height.trailing_zeros().min(remaining_log),
            Self::Linear { .. } => {
                let (j, offset, stride) = self.band(height);
                if offset == 0 { j.saturating_sub(1).min(remaining_log) }
                else { offset.trailing_zeros().min(remaining_log) / stride }
            }
        };
        Some((row, self.jump_bits(height, row).expect("available clipped row")))
    }

    pub fn weight(self, height: u32) -> usize { self.rows(height).max(1) as usize }

    pub fn cutoff(self, end: usize) -> usize {
        match self {
            Self::Fast => crate::online_cutoff(end),
            Self::Linear { .. } => (usize::BITS - end.leading_zeros()).max(1) as usize,
        }
    }

    /// Conservative height-only bound; does not predict a final log capacity.
    pub fn route_bound(self, height: u32) -> u64 {
        if height == 0 { return 0; }
        match self {
            Self::Fast => 2 * (height.ilog2() as u64 + 1),
            Self::Linear { inverse_epsilon } => {
                let (j, _, stride) = self.band(height);
                4 * (inverse_epsilon.get() as u64 + 1) * ((1u64 << stride) - 1) + j as u64 + 3
            }
        }
    }
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod tests;
