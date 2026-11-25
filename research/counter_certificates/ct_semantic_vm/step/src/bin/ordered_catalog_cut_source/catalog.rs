use crate::wire::{hash, Hash, Input};

pub type Coord = (u32, u64);
pub type Pin = (u64, Hash);

#[derive(Clone, Copy)]
pub struct Head {
    n: u64,
    height: u32,
    lo: Coord,
    hi: Coord,
    digest: Hash,
}

fn leb(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

pub struct Hashes<'a> {
    pub names: Vec<&'a [u8]>,
    buffer: Vec<u8>,
}

impl<'a> Hashes<'a> {
    pub fn new(names: Vec<&'a [u8]>) -> Self {
        Self { names, buffer: Vec::new() }
    }

    fn coord(&mut self, c: Coord) {
        let name = self.names[c.0 as usize];
        leb(name.len() as u64, &mut self.buffer);
        self.buffer.extend_from_slice(name);
        self.buffer.extend_from_slice(&c.1.to_be_bytes());
    }

    fn head(&mut self, n: u64, height: u32, lo: Coord, hi: Coord, body: Hash) -> Head {
        self.buffer.clear();
        self.buffer.extend_from_slice(b"ATS-sort-head-v1\0");
        leb(n, &mut self.buffer);
        leb(u64::from(height), &mut self.buffer);
        self.coord(lo);
        if n > 1 {
            self.coord(hi);
        }
        self.buffer.extend_from_slice(&body);
        Head { n, height, lo, hi, digest: hash(&self.buffer) }
    }

    pub fn leaf(&mut self, c: Coord, raw: Hash) -> Head {
        self.head(1, 0, c, c, raw)
    }

    fn parent(&mut self, a: Head, b: Head) -> Head {
        assert!(a.hi < b.lo);
        self.buffer.clear();
        self.buffer.extend_from_slice(b"ATS-sort-children-v1\0");
        self.buffer.extend_from_slice(&a.digest);
        self.buffer.extend_from_slice(&b.digest);
        let body = hash(&self.buffer);
        self.head(a.n.checked_add(b.n).unwrap(), 1 + a.height.max(b.height), a.lo, b.hi, body)
    }

    fn opaque(&mut self, r: &mut Input) -> Head {
        let n = r.u64();
        let height = r.u32();
        assert!(n > 0 && u64::from(height) < n && height >= 64 - (n-1).leading_zeros());
        let lo = (r.u32(), r.u64());
        let hi = if n == 1 { lo } else {
            let hi = (r.u32(), r.u64());
            assert!(lo < hi);
            hi
        };
        self.head(n, height, lo, hi, r.hash())
    }

    fn cut(&mut self, r: &mut Input, pin: Pin, fringe: &mut Vec<Option<Head>>,
           cherries: &mut Vec<(usize, usize)>) {
        let width = r.u32() as usize;
        assert!(width > 0 && width as u64 <= pin.0);
        let mut stack = Vec::<(Head, Option<usize>)>::new();
        let mut emitted = 0;
        for _ in 0..width.checked_mul(2).unwrap()-1 {
            match r.byte() {
                0 => {
                    let v = self.opaque(r);
                    stack.push((v, Some(fringe.len())));
                    fringe.push(Some(v));
                    emitted += 1;
                }
                1 => {
                    let (b,bi) = stack.pop().unwrap();
                    let (a,ai) = stack.pop().unwrap();
                    if let (Some(x), Some(y)) = (ai, bi) {
                        cherries.push((x,y));
                    }
                    stack.push((self.parent(a,b),None));
                }
                _ => panic!("invalid prior cut"),
            }
        }
        assert!(emitted == width && stack.len() == 1);
        let head = stack[0].0;
        assert_eq!((head.n,head.digest),pin);
    }

    pub fn update(&mut self, r: &mut Input, issued: &mut Vec<Pin>, count: u64,
                  mut fresh: Vec<Option<Head>>) {
        let sizes: Vec<u64> = (0..64).rev().filter(|&bit| (count >> bit) & 1 == 1)
            .map(|bit| 1u64 << bit).collect();
        let keep = issued.iter().zip(&sizes).take_while(|((n,_),size)| n == *size).count();
        let mut fringe = Vec::new();
        let mut cherries = Vec::new();
        let mut retired = 0;
        for pin in issued.drain(keep..) {
            self.cut(r, pin, &mut fringe, &mut cherries);
            retired += pin.0;
        }
        let f = fringe.len();
        let mut ranks = vec![0; f];
        let mut first = 0usize;
        for (index, &size) in sizes[keep..].iter().enumerate() {
            let new = usize::try_from(size - retired).unwrap();
            let end = first.checked_add(new).unwrap();
            assert!(end <= fresh.len());
            let mut assembly = Assembly::default();
            let stops = if index == 0 { f } else { 0 };
            for rank in 0..new.checked_add(stops).unwrap() {
                let i = r.u32() as usize;
                let item = if i < f {
                    assert!(index == 0);
                    ranks[i] = rank;
                    fringe[i].take().unwrap()
                } else {
                    let p = i - f;
                    assert!(first <= p && p < end);
                    fresh[p].take().unwrap()
                };
                assembly.push(self,item);
            }
            let root = assembly.finish(self);
            assert_eq!(size,root.n);
            issued.push((size,root.digest));
            first = end;
            retired = 0;
        }
        assert!(first == fresh.len() && retired == 0);
        // In any opened old subtree some bottom fork must straddle a competing
        // piece. Conversely an opened cherry with no competitor can be reused.
        for (a,b) in cherries {
            assert!(ranks[a]+1 < ranks[b]);
        }
    }
}

#[derive(Default)]
struct Assembly {
    // Set bits of the previous aligned starting offset, largest first.
    // This sparse counter also handles a legal old height exceeding 63.
    ones: Vec<u32>,
    boundaries: Vec<u32>,
    heads: Vec<Head>,
    prior: Option<(u32,Coord)>,
}

impl Assembly {
    fn push(&mut self, hashes: &mut Hashes, v: Head) {
        if let Some((height,last)) = self.prior {
            assert!(last < v.lo);
            let mut bit = v.height.max(height);
            while self.ones.last().is_some_and(|&i| i < bit) { self.ones.pop(); }
            while self.ones.last() == Some(&bit) {
                self.ones.pop();
                bit = bit.checked_add(1).unwrap();
            }
            self.ones.push(bit);
            // Zero-based index of the highest differing bit; only its order matters.
            while self.boundaries.last().is_some_and(|&other| other < bit) {
                self.join(hashes);
            }
            assert!(self.boundaries.last().is_none_or(|&other| other > bit));
            self.boundaries.push(bit);
        }
        self.prior = Some((v.height,v.hi));
        self.heads.push(v);
    }

    fn join(&mut self, hashes: &mut Hashes) {
        self.boundaries.pop().unwrap();
        let right = self.heads.pop().unwrap();
        let left = self.heads.last_mut().unwrap();
        *left = hashes.parent(*left,right);
    }

    fn finish(mut self, hashes: &mut Hashes) -> Head {
        while !self.boundaries.is_empty() { self.join(hashes); }
        assert_eq!(self.heads.len(),1);
        self.heads[0]
    }
}
