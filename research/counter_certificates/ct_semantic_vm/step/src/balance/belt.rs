use super::super::{index, read, Hash};
use std::io::Read;

pub(super) const LIMIT: u32 = (1 << 31) - 1;

#[derive(Clone, Copy)]
pub(super) struct Domain {
    bag: u8,
    root: u8,
}

pub(super) const RAW: Domain = Domain {
    bag: 0x29,
    root: 0x2a,
};
pub(super) const PAYLOAD: Domain = Domain {
    bag: 0x75,
    root: 0x76,
};

#[derive(Clone, Copy)]
pub(super) struct Item {
    pub(super) size: u32,
    pub(super) perfect: bool,
    pub(super) digest: Hash,
}

impl Item {
    fn encode(self) -> [u8; 36] {
        let mut out = [0; 36];
        let label = 2 * self.size + u32::from(!self.perfect);
        out[..4].copy_from_slice(&label.to_be_bytes());
        out[4..].copy_from_slice(&self.digest);
        out
    }

    fn read(input: &mut impl Read) -> Self {
        let label = u32::from_be_bytes(read(input));
        let size = label / 2;
        let perfect = label & 1 == 0;
        assert!(if perfect {
            size.is_power_of_two()
        } else {
            size >= 3
        });
        Self {
            size,
            perfect,
            digest: read(input),
        }
    }
}

impl Domain {
    pub(super) fn root(self, top: Option<Item>) -> Hash {
        let mut data = [0; 37];
        data[0] = self.root;
        if let Some(item) = top {
            data[1..].copy_from_slice(&item.encode());
        }
        index::hash(&data)
    }

    pub(super) fn empty(self) -> Hash {
        self.root(None)
    }

    pub(super) fn join(self, left: Item, right: Item) -> Item {
        let size = left.size.checked_add(right.size).unwrap();
        assert!(size <= LIMIT);
        let perfect = left.perfect && right.perfect && left.size == right.size;
        let digest = if perfect {
            let mut data = [1u8; 65];
            data[1..33].copy_from_slice(&left.digest);
            data[33..].copy_from_slice(&right.digest);
            index::hash(&data)
        } else {
            let mut data = [0u8; 73];
            data[0] = self.bag;
            data[1..37].copy_from_slice(&left.encode());
            data[37..].copy_from_slice(&right.encode());
            index::hash(&data)
        };
        Item {
            size,
            perfect,
            digest,
        }
    }

    fn close(self, input: &mut impl Read, items: &[Item]) -> Option<Item> {
        if items.is_empty() {
            return None;
        }
        let mut stack = Vec::with_capacity(items.len());
        let mut cursor = items.iter();
        for _ in 1..2 * items.len() {
            match read::<1>(input)[0] {
                0 => stack.push(*cursor.next().unwrap()),
                1 => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    stack.push(self.join(left, right));
                }
                _ => panic!("bad closing instruction"),
            }
        }
        assert!(cursor.next().is_none() && stack.len() == 1);
        stack.pop()
    }

    pub(super) fn append(self, input: &mut impl Read, count: u32, old: Hash, leaf: Hash) -> Hash {
        let pieces = usize::from(read::<1>(input)[0]);
        assert!(pieces < 32 && count < LIMIT);
        let mut items: Vec<_> = (0..pieces).map(|_| Item::read(input)).collect();
        let prior = self.close(input, &items);
        assert_eq!(prior.map_or(0, |item| item.size), count);
        assert_eq!(self.root(prior), old);
        items.push(Item {
            size: 1,
            perfect: true,
            digest: leaf,
        });
        let updated = self.close(input, &items).unwrap();
        assert_eq!(updated.size, count + 1);
        self.root(Some(updated))
    }
}
