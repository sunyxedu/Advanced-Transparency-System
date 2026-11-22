use crate::wire::{h, Hash, Input};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Desc {
    pub base: u64,
    pub height: u8,
    pub count: u64,
    pub before: Hash,
    pub after: Hash,
}

impl Desc {
    pub fn header(self) -> [u8; 17] {
        let mut out = [0; 17];
        out[..8].copy_from_slice(&self.base.to_be_bytes());
        out[8] = self.height;
        out[9..].copy_from_slice(&self.count.to_be_bytes());
        out
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.header());
        out.push(u8::from(self.before != self.after));
        out.extend(self.before);
        if self.before != self.after {
            out.extend(self.after);
        }
    }

    pub fn end(self) -> u64 {
        self.base + (1u64 << self.height)
    }
}

pub(super) struct Suite {
    pub bits: u8,
    pub domain: Hash,
    pub empty: Desc,
}

impl Suite {
    pub fn new(scope: Hash, bits: u8) -> Self {
        assert!((1..=63).contains(&bits));
        let domain = h(b"SCpage01", &[&scope, &[bits]]);
        let zero = h(b"SCempty1", &[&domain]);
        let empty = Desc {
            base: 0,
            height: 0,
            count: 0,
            before: zero,
            after: zero,
        };
        Self {
            bits,
            domain,
            empty,
        }
    }

    pub fn validate(&self, d: Desc) {
        assert!(d.height <= self.bits && d.base < 1u64 << self.bits);
        let width = 1u64 << d.height;
        assert_eq!(d.base & (width - 1), 0);
        if d.count == 0 {
            assert_eq!(d, self.empty);
        } else if d.height == 0 {
            assert_eq!(d.count, 1);
        } else {
            assert!((2..=width).contains(&d.count));
        }
    }

    pub fn read(&self, r: &mut Input) -> Desc {
        let (base, height, count) = (r.u64(), r.byte(), r.u64());
        let changed = r.byte();
        let before = r.hash();
        let after = change(r, changed, before);
        let d = Desc {
            base,
            height,
            count,
            before,
            after,
        };
        self.validate(d);
        d
    }

    pub fn join(&self, a: Desc, b: Desc) -> Desc {
        let height = (64 - (a.base ^ b.base).leading_zeros()) as u8;
        assert!(a.count != 0 && b.count != 0 && a.base < b.base && a.height.max(b.height) < height);
        let (l, r) = (a.header(), b.header());
        let branch = |x: &Hash, y: &Hash| h(b"SCfork01", &[&self.domain, &l, &r, x, y]);
        let before = branch(&a.before, &b.before);
        let after = if a.before == a.after && b.before == b.after {
            before
        } else {
            branch(&a.after, &b.after)
        };
        Desc {
            base: (a.base >> height) << height,
            height,
            count: a.count + b.count,
            before,
            after,
        }
    }

    fn split(&self, expected: Desc, r: &mut Input) -> (Desc, Desc) {
        let (a, b) = (self.read(r), self.read(r));
        assert_eq!(self.join(a, b), expected);
        (a, b)
    }

    fn compose(&self, a: Desc, b: Desc, r: &mut Input) -> Desc {
        if a.count == 0 {
            return b;
        }
        if b.count == 0 {
            return a;
        }
        if a.end() <= b.base {
            return self.join(a, b);
        }
        if b.end() <= a.base {
            return self.join(b, a);
        }
        if a.height == b.height {
            if a.count == b.count && a.after == b.before {
                return Desc {
                    after: b.after,
                    ..a
                };
            }
            assert!(a.height > 0);
            let (al, ar) = self.split(a, r);
            let (bl, br) = self.split(b, r);
            return self.join(self.compose(al, bl, r), self.compose(ar, br, r));
        }
        if a.height > b.height {
            let (al, ar) = self.split(a, r);
            if b.base < a.base + (1 << (a.height - 1)) {
                self.join(self.compose(al, b, r), ar)
            } else {
                self.join(al, self.compose(ar, b, r))
            }
        } else {
            let (bl, br) = self.split(b, r);
            if a.base < b.base + (1 << (b.height - 1)) {
                self.join(self.compose(a, bl, r), br)
            } else {
                self.join(bl, self.compose(a, br, r))
            }
        }
    }

    pub fn binary(&self, roots: &[Desc], r: &mut Input) -> Desc {
        match roots {
            [] => self.empty,
            [one] => *one,
            _ => {
                let half = roots.len() / 2;
                let a = self.binary(&roots[..half], r);
                let b = self.binary(&roots[half..], r);
                let mut proof = Input(r.field());
                assert_eq!(proof.take(8), b"SCjoin01");
                let result = self.compose(a, b, &mut proof);
                proof.done();
                result
            }
        }
    }
}

pub(super) fn change(r: &mut Input, flag: u8, before: Hash) -> Hash {
    match flag {
        0 => before,
        1 => {
            let after = r.hash();
            assert_ne!(after, before);
            after
        }
        _ => panic!("invalid scoped change flag"),
    }
}
