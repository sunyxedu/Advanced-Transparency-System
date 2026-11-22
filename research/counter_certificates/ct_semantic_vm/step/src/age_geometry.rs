//! Canonical alphabetic prefix geometry for birth ordinal i and range budget H*(ceil(i/3)).

struct Run {
    start: u64,
    coord: u64,
    unit: u64,
}

pub struct Geometry {
    count: u64,
    bits: u32,
    total: u64,
    runs: Vec<Run>,
}

impl Geometry {
    pub fn new(count: u64, capacities: &[u32]) -> Self {
        let budget = |i: u64| {
            let n = i.div_ceil(3);
            let b = capacities.partition_point(|x| u64::from(*x) < n);
            assert!(b < capacities.len());
            b
        };
        let bits = if count == 0 { 0 } else { budget(count - 1) };
        let mut runs = Vec::new();
        let (mut start, mut coord) = (0, 0u64);
        for (h, size) in capacities.iter().take(bits + 1).enumerate() {
            if start == count {
                break;
            }
            let stop = count.min(3 * u64::from(*size) + 1);
            let unit = 1u64.checked_shl(u32::try_from(bits - h).unwrap()).unwrap();
            runs.push(Run { start, coord, unit });
            coord = coord.checked_add((stop - start).checked_mul(unit).unwrap()).unwrap();
            start = stop;
        }
        assert_eq!(start, count);
        Self { count, bits: u32::try_from(bits).unwrap(), total: coord, runs }
    }

    pub fn coord(&self, i: u64) -> u64 {
        assert!(i <= self.count);
        if i == self.count {
            return self.total;
        }
        let run = &self.runs[self.runs.partition_point(|r| r.start <= i) - 1];
        run.coord + (i - run.start) * run.unit
    }

    pub fn split(&self, a: u64, e: u64) -> u64 {
        assert!(a < e && e <= self.count && e - a >= 2);
        let lo = self.coord(a);
        let bit = (lo ^ (self.coord(e) - 1)).ilog2();
        let mid = ((lo >> bit) + 1) << bit;
        let run = &self.runs[self.runs.partition_point(|r| r.coord <= mid) - 1];
        let offset = mid - run.coord;
        assert_eq!(offset % run.unit, 0);
        let k = run.start + offset / run.unit;
        assert!(a < k && k < e);
        k
    }

    pub fn excess(&self) -> u32 {
        if self.count == 0 {
            return 0;
        }
        u64::BITS - (self.total - 1).leading_zeros() - self.bits
    }
}

#[cfg(test)]
mod tests {
    use super::Geometry;
    include!("bin/covering_history/capacities.rs");

    #[test]
    fn birth_boundaries_and_largest_native_ordinal() {
        for (n, total, excess, k, middle) in [
            (2, 2, 1, 1, 1),
            (4, 4, 2, 2, 2),
            (7, 11, 3, 4, 8),
            (21, 64, 3, 4, 32),
            (37, 145, 4, 21, 128),
            (464, 6069, 4, 21, 4096),
            (54511, 1924388, 4, 21, 1048576),
            (12884901886, 663221066537, 5, 1058827, 549755813888),
        ] {
            let g = Geometry::new(n, CAPACITY);
            assert_eq!((g.coord(n), g.excess(), g.split(0, n), g.coord(k)), (total, excess, k, middle));
        }
    }
}
