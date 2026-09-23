#[derive(Clone, Debug, Default)]
pub(crate) struct BitBuffer {
    pub(crate) words: Vec<u64>,
    pub(crate) len: usize,
}

pub(crate) const fn mask(width: u32) -> u64 {
    if width == 64 { u64::MAX } else { (1u64 << width) - 1 }
}

impl BitBuffer {
    pub(crate) fn extend_zeroed(&mut self, bits: usize) -> Option<usize> {
        let start = self.len;
        let end = start.checked_add(bits)?;
        let words = end / 64 + usize::from(end % 64 != 0);
        self.words.resize(words, 0);
        self.len = end;
        Some(start)
    }

    pub(crate) fn read(&self, start: usize, width: u32) -> u64 {
        assert!(width <= 64 && start <= self.len && width as usize <= self.len - start);
        if width == 0 {
            return 0;
        }
        let word = start / 64;
        let shift = (start % 64) as u32;
        let mut value = self.words[word] >> shift;
        if width > 64 - shift {
            value |= self.words[word + 1] << (64 - shift);
        }
        value & mask(width)
    }

    pub(crate) fn write(&mut self, start: usize, width: u32, value: u64) {
        assert!(width <= 64 && start <= self.len && width as usize <= self.len - start);
        assert_eq!(value & !mask(width), 0);
        if width == 0 {
            return;
        }
        let word = start / 64;
        let shift = (start % 64) as u32;
        let low_mask = mask(width) << shift;
        self.words[word] = (self.words[word] & !low_mask) | (value << shift);
        if width > 64 - shift {
            let high_width = width - (64 - shift);
            self.words[word + 1] = (self.words[word + 1] & !mask(high_width))
                | (value >> (64 - shift));
        }
    }
}
