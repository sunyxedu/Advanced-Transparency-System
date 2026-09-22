use crate::CAPACITY;

/// A fixed number of ternary bottom levels, with binary levels above them.
/// Table construction is explicit setup; append scans only the fixed prefix.
pub struct Profile {
    levels: usize,
    widths: Vec<u64>,
    delays: Vec<u64>,
    block: u64,
}
impl Profile {
    pub fn new(levels: usize) -> Self {
        // All experimental profiles are well inside this declared limit.
        assert!(levels <= 20);
        let mut this = Self { levels, widths: vec![1], delays: vec![0], block: 3u64.pow(levels as u32) };
        while let Some(width) = this.widths.last().unwrap().checked_mul(this.arity(this.widths.len()) as u64) {
            let h = this.widths.len();
            let delay = if h == 1 { 0 } else { this.delays[h-1]+this.widths[h-2] };
            this.widths.push(width);
            this.delays.push(delay);
        }
        this
    }
    pub fn levels(&self) -> usize { self.levels }
    pub fn arity(&self, height: usize) -> usize { if height <= self.levels { 3 } else { 2 } }
    pub fn width(&self, height: usize) -> Option<u64> { self.widths.get(height).copied() }
    pub fn delay(&self, height: usize) -> Option<u64> { self.delays.get(height).copied() }
    pub fn allocated_bytes(&self) -> usize { (self.widths.capacity()+self.delays.capacity())*size_of::<u64>() }
    pub fn event(&self, n: u64) -> Option<usize> {
        assert!((1..=CAPACITY).contains(&n));
        for h in 1..=self.levels {
            let width = self.widths[h];
            let delay = self.delays[h];
            if n >= width+delay && n % width == delay { return Some(h); }
        }
        let shifted = n+(self.block+1)/2;
        if shifted % self.block != 0 { return None; }
        let h = self.levels+1+(shifted/self.block).trailing_zeros() as usize;
        self.widths.get(h).and_then(|w| w.checked_add(self.delays[h]))
            .filter(|&birth| n >= birth).map(|_| h)
    }
}
