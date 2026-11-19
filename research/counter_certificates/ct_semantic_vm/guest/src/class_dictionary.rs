use std::io::Read;
use crate::{read,valid};

struct Branch { bit: usize, left: usize, right: usize }

pub struct Slot {
    pub name: Vec<u8>,
    pub class: usize,
    pub last: Option<u64>,
}

pub struct Dictionary {
    pub slots: Vec<Slot>,
    pub members: Vec<usize>,
    branches: Vec<Branch>,
    root: usize,
}

fn common_bits(a:&[u8], b:&[u8]) -> usize {
    for (i,(&x,&y)) in a.iter().zip(b).enumerate() {
        if x!=y { return 8*i+(x^y).leading_zeros() as usize; }
    }
    // Names are strictly sorted and printable. The shorter name ends with an implicit zero.
    assert!(a.len()<b.len());
    8*a.len()+b[a.len()].leading_zeros() as usize
}

impl Dictionary {
    pub fn load(r:&mut impl Read) -> Self {
        let d=u32::from_be_bytes(read(r)) as usize;
        let c=u32::from_be_bytes(read(r)) as usize;
        assert!(c<=d && (d==0)==(c==0));
        let class_bytes=if c>1 && c<d { ((usize::BITS-(c-1).leading_zeros()) as usize).div_ceil(8) } else { 0 };
        let mut slots=Vec::new();
        let mut members=Vec::new();
        for i in 0..d {
            let len=u16::from_be_bytes(read(r)) as usize;
            assert!((1..=1024).contains(&len));
            let mut name=vec![0;len];
            r.read_exact(&mut name).unwrap();
            assert!(valid(&name) && slots.last().is_none_or(|s:&Slot| s.name<name));
            let mut bytes=[0;4];
            r.read_exact(&mut bytes[4-class_bytes..]).unwrap();
            let class=if d==c {i} else {u32::from_be_bytes(bytes) as usize};
            assert!(class<c && class<=members.len());
            if class==members.len() { members.push(0); }
            members[class]+=1;
            slots.push(Slot { name,class,last:None });
        }
        assert_eq!(members.len(),c);
        let mut branches=Vec::new();
        let mut pending:Vec<(usize,usize)>=Vec::new();
        let mut root=0;
        for i in 1..d {
            let bit=common_bits(&slots[i-1].name,&slots[i].name);
            while pending.last().is_some_and(|v|v.0>bit) {
                let (previous,left)=pending.pop().unwrap();
                branches.push(Branch {bit:previous,left,right:root});
                root=d+branches.len()-1;
            }
            assert!(pending.last().is_none_or(|v|v.0<bit));
            pending.push((bit,root));
            root=i;
        }
        while let Some((bit,left))=pending.pop() {
            branches.push(Branch {bit,left,right:root});
            root=d+branches.len()-1;
        }
        Self { slots,members,branches,root }
    }

    pub fn lookup(&self,name:&[u8]) -> usize {
        let d=self.slots.len();
        assert!(d>0);
        let mut i=self.root;
        while i>=d {
            let b=&self.branches[i-d];
            let pos=b.bit/8;
            assert!(pos<=name.len());
            let byte=name.get(pos).copied().unwrap_or(0);
            i=if byte & (0x80 >> (b.bit%8))==0 {b.left} else {b.right};
        }
        assert_eq!(self.slots[i].name,name);
        i
    }
}
