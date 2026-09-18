//! Standard reflected-radix Gray focus pointers; not a new counter algorithm.
pub(crate) struct Calendar<const B: usize> {
    digits: [i8; 64],
    directions: [i8; 64],
    focus: [usize; 65],
    powers: Vec<u64>,
    delays: Vec<u64>,
}

impl<const B: usize> Calendar<B> {
    pub(crate) fn new() -> Self {
        let mut this = Self {
            digits: [0; 64], directions: [1; 64], focus: std::array::from_fn(|i| i),
            powers: vec![1], delays: vec![0],
        };
        while let Some(power) = this.powers.last().unwrap().checked_mul(B as u64) {
            let h = this.powers.len();
            let delay = if h == 1 { 0 } else { this.delays[h-1] * B as u64 + 1 };
            this.powers.push(power);
            this.delays.push(delay);
        }
        assert_eq!(this.step(), (0, 1)); // z = 1, before the first append
        this
    }

    fn step(&mut self) -> (usize, usize) {
        let j = self.focus[0];
        assert!(j < self.digits.len());
        self.focus[0] = 0;
        let direction = self.directions[j];
        self.digits[j] += direction;
        let unit = if direction > 0 { self.digits[j] } else { B as i8 - 1 - self.digits[j] };
        if self.digits[j] == 0 || self.digits[j] == B as i8 - 1 {
            self.directions[j] = -direction;
            self.focus[j] = self.focus[j+1];
            self.focus[j+1] = j+1;
        }
        (j, unit as usize)
    }

    pub(crate) fn next(&mut self, size: u64) -> Option<usize> {
        let mut event = (0, 0);
        for _ in 0..B-1 { event = self.step(); }
        let height = event.0 + 1;
        (event.1 == 1 && self.powers.get(height).is_some_and(|&power| {
            power.checked_add(self.delays[height]).is_some_and(|birth| size >= birth)
        })).then_some(height)
    }

    pub(crate) fn allocated_bytes(&self) -> usize {
        (self.powers.capacity() + self.delays.capacity()) * size_of::<u64>()
    }
}
