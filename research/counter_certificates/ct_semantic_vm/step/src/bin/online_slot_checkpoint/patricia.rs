use crate::wire::{h, Hash};

pub enum Tree {
    Leaf { key: Hash, hash: Hash },
    Fork { sample: Hash, bit: u8, hash: Hash, left: Box<Tree>, right: Box<Tree> },
}

fn direction(key: &Hash, bit: u8) -> bool {
    key[usize::from(bit)/8] & (128 >> (bit%8)) != 0
}

fn difference(a: &Hash, b: &Hash) -> u16 {
    for (i,(&x,&y)) in a.iter().zip(b).enumerate() {
        if x!=y {
            return 8*i as u16+(x^y).leading_zeros() as u16;
        }
    }
    256
}

impl Tree {
    pub fn digest(&self) -> &Hash {
        match self { Self::Leaf {hash,..} | Self::Fork {hash,..} => hash }
    }

    fn sample(&self) -> &Hash {
        match self { Self::Leaf {key,..} => key, Self::Fork {sample,..} => sample }
    }

    fn fork(bit: u8, left: Box<Self>, right: Box<Self>) -> Box<Self> {
        let hash=h(b"BMFORK01",&[&[bit],left.digest(),right.digest()]);
        Box::new(Self::Fork {sample:*left.sample(),bit,hash,left,right})
    }

    pub fn put(old: Option<Box<Self>>, key: Hash, hash: Hash) -> Box<Self> {
        let Some(node)=old else { return Box::new(Self::Leaf {key,hash}); };
        let split=difference(node.sample(),&key);
        let level=match &*node {Self::Leaf{..}=>256,Self::Fork{bit,..}=>u16::from(*bit)};
        if split<level {
            let bit=split as u8;
            let value=Box::new(Self::Leaf {key,hash});
            return if direction(&key,bit) {Self::fork(bit,node,value)} else {Self::fork(bit,value,node)};
        }
        match *node {
            Self::Leaf{key:prior,..} => {
                assert_eq!(prior,key);
                Box::new(Self::Leaf{key,hash})
            }
            Self::Fork{bit,left,right,..} => {
                if direction(&key,bit) {
                    Self::fork(bit,left,Self::put(Some(right),key,hash))
                } else {
                    Self::fork(bit,Self::put(Some(left),key,hash),right)
                }
            }
        }
    }
}
