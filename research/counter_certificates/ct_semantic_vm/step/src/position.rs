use super::{index, read, Hash};
use std::io::Read;

pub(crate) fn join(left: Hash, right: Hash) -> Hash {
    let mut data = [1; 65];
    data[1..33].copy_from_slice(&left);
    data[33..].copy_from_slice(&right);
    index::hash(&data)
}

fn ascend(input: &mut impl Read, mut value: Hash, mut rank: usize, count: usize) -> Hash {
    for _ in 0..count {
        let sibling = read(input);
        value = if rank & 1 != 0 {
            join(sibling, value)
        } else {
            join(value, sibling)
        };
        rank >>= 1;
    }
    value
}

fn jump_claim(lower: usize, upper: usize, block: usize, bottom: Hash, top: Hash) -> Vec<u8> {
    assert!(lower < upper && upper <= 31 && block < 1 << (upper - lower));
    let mut journal = b"LPJUMP01".to_vec();
    journal.extend_from_slice(&[lower as u8, upper as u8]);
    journal.extend_from_slice(&(block as u32).to_be_bytes());
    journal.extend_from_slice(&bottom);
    journal.extend_from_slice(&top);
    journal
}

pub fn verify_static_path(mut input: impl Read) -> Vec<u8> {
    assert_eq!(&read::<8>(&mut input), b"LPJUMP01");
    let lower = usize::from(read::<1>(&mut input)[0]);
    let upper = usize::from(read::<1>(&mut input)[0]);
    let block = u32::from_be_bytes(read(&mut input)) as usize;
    let bottom = read(&mut input);
    let top = read(&mut input);
    let claim = jump_claim(lower, upper, block, bottom, top);
    assert_eq!(ascend(&mut input, bottom, block, upper - lower), top);
    assert_eq!(input.read(&mut [0; 1]).unwrap(), 0);
    claim
}

fn mask(input: &mut impl Read) -> u64 {
    let length = usize::from(u16::from_be_bytes(read(input)));
    assert!(length <= 8);
    let mut bytes = [0; 8];
    input.read_exact(&mut bytes[..length]).unwrap();
    assert!(length == 0 || bytes[length - 1] != 0);
    u64::from_le_bytes(bytes)
}

fn mask_encoding(value: u64) -> Vec<u8> {
    let length = (64 - value.leading_zeros() as usize).div_ceil(8);
    let mut out = (length as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&value.to_le_bytes()[..length]);
    out
}

pub(crate) fn released(size: usize, height: usize) -> usize {
    let lag = if height == 0 {
        0
    } else {
        (1usize << (height - 1)) - 1
    };
    size.saturating_sub(lag) >> height
}

fn below_split(m: u64) -> u64 {
    let lo = m.trailing_zeros();
    let hi = 63 - m.leading_zeros();
    let bit = 31 - (lo ^ hi).leading_zeros();
    let mid = (hi >> bit) << bit;
    (1u64 << mid) - 1
}

fn open_cell(input: &mut impl Read, m: u64, bit: u64, value: Hash) -> Hash {
    assert_ne!(m & bit, 0);
    if m == bit {
        return value;
    }
    let lower = below_split(m);
    let (left, right) = if bit & lower != 0 {
        (open_cell(input, m & lower, bit, value), read(input))
    } else {
        (read(input), open_cell(input, m & !lower, bit, value))
    };
    let mut data = [0; 72];
    data[..8].copy_from_slice(b"LMFORK01");
    data[8..40].copy_from_slice(&left);
    data[40..].copy_from_slice(&right);
    index::hash(&data)
}

#[derive(Clone, Copy)]
pub(crate) struct Tape {
    pub size: usize,
    pub mask: u64,
    pub root: Hash,
}

impl Tape {
    pub(crate) fn read(input: &mut impl Read) -> Self {
        let size = u32::from_be_bytes(read(input)) as usize;
        assert!(size <= 0x7fff_ffff);
        Self {
            size,
            mask: mask(input),
            root: read(input),
        }
    }
    pub(crate) fn encode(self) -> Vec<u8> {
        let mut out = (self.size as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&mask_encoding(self.mask));
        out.extend_from_slice(&self.root);
        out
    }
    pub(crate) fn check(
        self,
        input: &mut impl Read,
        p: usize,
        value: Hash,
        verify: &mut impl FnMut(&[u8]),
    ) {
        let h = usize::from(read::<1>(input)[0]);
        let lo = usize::from(read::<1>(input)[0]);
        assert!(p < self.size && h < 31 && lo <= h);
        let i = p >> h;
        assert!(2 * released(self.size, h + 1) <= i && i < released(self.size, h));
        let bottom = ascend(input, value, p, lo);
        let top = if lo < h {
            let root = read(input);
            verify(&jump_claim(lo, h, (p % (1 << h)) >> lo, bottom, root));
            root
        } else {
            bottom
        };
        let cell = 2 * h + (i & 1);
        assert_eq!(open_cell(input, self.mask, 1u64 << cell, top), self.root);
    }
}

pub fn position_read(mut input: impl Read, mut verify: impl FnMut(&[u8])) -> Vec<u8> {
    assert_eq!(&read::<8>(&mut input), b"LPREAD01");
    let tape = Tape::read(&mut input);
    let p = u32::from_be_bytes(read(&mut input));
    let v = read(&mut input);
    tape.check(&mut input, p as usize, v, &mut verify);
    assert_eq!(input.read(&mut [0; 1]).unwrap(), 0);
    let mut journal = b"LPREAD01".to_vec();
    journal.extend_from_slice(&tape.encode());
    journal.extend_from_slice(&p.to_be_bytes());
    journal.extend_from_slice(&v);
    journal
}
