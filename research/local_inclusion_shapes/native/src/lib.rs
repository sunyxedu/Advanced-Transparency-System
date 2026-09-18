//! Direct canonical binary inclusion; no historical-prefix acceleration.
use ats_compact_radix_experiment::{CAPACITY, DigestProof, Summary};

pub type Result<T> = std::result::Result<T, &'static str>;
fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Topology { Flat, Nested { flat_limit: u64 } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sibling {
    pub start: u64,
    pub end: u64,
    pub left: bool,
}
#[derive(Clone, Copy, Default, Debug)]
pub struct Work {
    pub peak_lookups: usize,
    pub near_boundary_probes: usize,
    pub selection_probes: usize,
    pub far_selections: usize,
}

struct Forest { n: u64, x: u64, t: u32, mask: u64, ranges: u64 }
impl Forest {
    fn new(n: u64) -> Self {
        assert!(n >= 1 && n <= CAPACITY);
        let x = n+1;
        let t = x.ilog2();
        let mask = (x >> 1) & !(x & (x >> 2)) & ((1u64 << (t-1))-1);
        Self { n, x, t, mask, ranges: mask.count_ones() as u64+1 }
    }
    fn tail(&self, k: u32) -> u64 {
        assert!(k <= self.t);
        let mask = (1u64 << k)-1;
        mask+(self.x & mask)
    }
    fn peak(&self, j: u32) -> (u64,u64) { (self.n-self.tail(j+1),self.n-self.tail(j)) }
    fn locate(&self, index: u64, work: &mut Work) -> (u32,u32,u32,u64) {
        let recency = self.n-index;
        let k = (recency+1).ilog2();
        work.peak_lookups += 1;
        let j = if self.tail(k) >= recency { k-1 } else { k };
        let below = self.mask & ((1u64 << j)-1);
        let lo = u64::BITS-below.leading_zeros();
        let above = self.mask & !((1u64 << j)-1);
        let hi = if above != 0 { above.trailing_zeros() } else { self.t-1 };
        (j,lo,hi,below.count_ones() as u64+1)
    }
    fn first_boundaries(&self, count: u64, work: &mut Work) -> Vec<u64> {
        assert!(count < self.ranges);
        let mut mask = self.mask;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            work.near_boundary_probes += 1;
            let j = mask.trailing_zeros();
            mask &= mask-1;
            out.push(self.n-self.tail(j+1));
        }
        out
    }
    /// Portable binary selection. No PDEP/BMI2 or unit-cost select assumption.
    fn selected_boundary(&self, mut rank: u64, work: &mut Work) -> u64 {
        assert!(rank >= 1 && rank <= self.mask.count_ones() as u64);
        work.far_selections += 1;
        let mut mask = self.mask;
        let mut offset = 0u32;
        let mut width = (u64::BITS-mask.leading_zeros()).next_power_of_two();
        while width > 1 {
            work.selection_probes += 1;
            let half = width/2;
            let low = mask & ((1u64 << half)-1);
            let count = low.count_ones() as u64;
            if rank <= count { mask = low; }
            else { mask >>= half; offset += half; rank -= count; }
            width = half;
        }
        assert_eq!((mask,rank),(1,1));
        self.n-self.tail(offset+1)
    }
}

fn perfect_path(mut start: u64, mut end: u64, index: u64) -> Vec<Sibling> {
    let mut out = Vec::new();
    while end-start > 1 {
        let middle = start+(end-start)/2;
        if index < middle {
            out.push(Sibling { start: middle, end, left: false }); end = middle;
        } else {
            out.push(Sibling { start, end: middle, left: true }); start = middle;
        }
    }
    out.reverse(); out
}

fn mmb_path(n: u64, index: u64, work: &mut Work) -> Vec<Sibling> {
    let forest = Forest::new(n);
    let (j,lo,hi,rank) = forest.locate(index,work);
    let (start,end) = forest.peak(j);
    let range_start = n-forest.tail(hi+1);
    let mut upper = Vec::new();
    let mut boundary = n;
    for at in forest.first_boundaries(rank-1,work) {
        upper.push(Sibling { start: at, end: boundary, left: false }); boundary = at;
    }
    if range_start > 0 { upper.push(Sibling { start: 0, end: range_start, left: true }); }
    for k in lo..j {
        let (a,b) = forest.peak(k);
        upper.push(Sibling { start: a, end: b, left: false });
    }
    if start > range_start { upper.push(Sibling { start: range_start, end: start, left: true }); }
    let mut out = perfect_path(start,end,index);
    out.extend(upper.into_iter().rev());
    out
}
fn fold_path(n: u64, index: u64) -> Vec<Sibling> {
    let mut out = Vec::new();
    if index > 0 { out.push(Sibling { start: 0, end: index, left: true }); }
    for j in index+1..n { out.push(Sibling { start: j, end: j+1, left: false }); }
    out
}
fn bag_path(n: u64, index: u64, flat_limit: u64, work: &mut Work) -> Vec<Sibling> {
    if n <= flat_limit { fold_path(n,index) } else { mmb_path(n,index,work) }
}
fn nested_path(n: u64, index: u64, flat_limit: u64, work: &mut Work) -> Result<Vec<Sibling>> {
    let forest = Forest::new(n);
    let (j,lo,hi,rank) = forest.locate(index,work);
    let (start,end) = forest.peak(j);
    let mut out = perfect_path(start,end,index);
    for sibling in bag_path((hi-lo+1) as u64,(hi-j) as u64,flat_limit,work) {
        out.push(Sibling {
            start: n-forest.tail(hi+1-sibling.start as u32),
            end: n-forest.tail(hi+1-sibling.end as u32), left: sibling.left,
        });
    }
    let outer = bag_path(forest.ranges,forest.ranges-rank,flat_limit,work);
    let budget = (forest.ranges-1).min(3*rank);
    let mut needed = 0;
    let mut far = None;
    for sibling in &outer {
        for k in [sibling.start,sibling.end] {
            if k == 0 || k == forest.ranges { continue; }
            let wanted = forest.ranges-k;
            needed = needed.max(wanted);
            if wanted > budget {
                require(far.is_none() || far == Some(wanted), "multiple far range boundaries")?;
                far = Some(wanted);
            }
        }
    }
    let boundaries = forest.first_boundaries(budget.min(needed),work);
    let selected = far.map(|wanted| (wanted,forest.selected_boundary(wanted,work)));
    let boundary = |k| {
        if k == 0 { return 0; }
        if k == forest.ranges { return n; }
        let wanted = forest.ranges-k;
        match selected {
            Some((selected,value)) if selected == wanted => value,
            _ => boundaries[wanted as usize-1],
        }
    };
    out.extend(outer.into_iter().map(|s| Sibling { start: boundary(s.start), end: boundary(s.end), left: s.left }));
    Ok(out)
}

/// One path, including all public sizes/directions needed by the sized hash
/// encoding. This API creates no complete endpoint tree or public hash table.
pub fn path(n: u64, index: u64, topology: Topology) -> Result<(Vec<Sibling>,Work)> {
    require(n > 0 && n <= CAPACITY && index < n, "inclusion endpoint/index")?;
    let mut work = Work::default();
    let out = match topology {
        Topology::Flat => mmb_path(n,index,&mut work),
        Topology::Nested { flat_limit } => {
            require(flat_limit <= 8, "flat-prefix threshold")?;
            nested_path(n,index,flat_limit,&mut work)?
        }
    };
    let (mut start,mut end) = (index,index+1);
    for sibling in &out {
        require(sibling.start < sibling.end, "empty sibling interval")?;
        if sibling.left {
            require(sibling.end == start, "left sibling coverage")?; start = sibling.start;
        } else {
            require(sibling.start == end, "right sibling coverage")?; end = sibling.end;
        }
    }
    require((start,end) == (0,n), "path source coverage")?;
    Ok((out,work))
}

pub struct DirectVerifier { context: [u8;32], topology: Topology }
impl DirectVerifier {
    pub fn new(context: [u8;32], topology: Topology) -> Self { Self { context, topology } }
    pub fn inclusion(&self, cp: Summary, index: u64, record: &[u8], proof: &DigestProof) -> Result<()> {
        let (siblings,_) = path(cp.size,index,self.topology)?;
        require(proof.hashes.len() == siblings.len(), "inclusion digest count")?;
        let mut current = Summary::leaf(&self.context,record);
        for (node,&digest) in siblings.iter().zip(&proof.hashes) {
            let sibling = Summary { size: node.end-node.start, digest };
            let children = if node.left { [sibling,current] } else { [current,sibling] };
            current = Summary::join(&self.context,&children)?;
        }
        require(current == cp, "inclusion root mismatch")
    }
}

#[cfg(test)]
mod tests;
