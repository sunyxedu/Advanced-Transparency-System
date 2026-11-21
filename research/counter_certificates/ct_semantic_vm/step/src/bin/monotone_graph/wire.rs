use risc0_zkvm::sha::{Impl, Sha256};

pub type Hash = [u8; 32];

pub fn hash(data: &[u8]) -> Hash {
    Impl::hash_bytes(data).as_bytes().try_into().unwrap()
}

pub fn h(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut data = Vec::with_capacity(tag.len() + parts.iter().map(|p| p.len()).sum::<usize>());
    data.extend_from_slice(tag);
    for part in parts {
        data.extend_from_slice(part);
    }
    hash(&data)
}

pub struct Input<'a>(pub &'a [u8]);

#[allow(dead_code)]
pub fn source_initial(mode: u8, initial: Hash, image: Hash) {
    match mode {
        0 => assert_eq!(initial, h(b"MGstateless1", &[&image])),
        1 => assert_eq!(initial, image),
        2 => assert_eq!(initial, hash(b"CPCHAIN0")),
        _ => panic!("unknown original source ABI"),
    }
}

impl<'a> Input<'a> {
    pub fn take(&mut self, count: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(count);
        self.0 = rest;
        head
    }
    pub fn byte(&mut self) -> u8 {
        self.take(1)[0]
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
    pub fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.take(8).try_into().unwrap())
    }
    pub fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }
    pub fn field(&mut self) -> &'a [u8] {
        let n = self.u32() as usize;
        self.take(n)
    }
    pub fn done(&self) {
        assert!(self.0.is_empty());
    }
    pub fn profile(&mut self) -> (u8, Hash, Hash, Hash, Hash) {
        let bits = self.byte();
        let origin = self.field();
        let policy = self.hash();
        let initial = self.hash();
        let image = self.hash();
        let scope = h(
            b"MGscope1",
            &[
                &(origin.len() as u64).to_be_bytes(),
                origin,
                &policy,
                &initial,
                &image,
                &[bits],
            ],
        );
        (bits, scope, policy, initial, image)
    }
}
