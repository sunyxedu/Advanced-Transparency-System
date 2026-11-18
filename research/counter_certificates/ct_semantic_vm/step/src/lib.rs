use std::io::Read;
use risc0_zkvm::sha::Digest;

#[allow(dead_code)]
mod index {
    include!("../../guest/src/index.rs");

    pub fn patricia_leaf(key: &[u8], root: Hash) -> Hash { map_leaf(key,root) }
    pub fn patricia_fork(bit: u32, left: Hash, right: Hash) -> Hash { branch(bit,left,right) }
    pub fn key_split(a: &[u8], b: &[u8]) -> u32 { split_bit(a,b) }
    pub fn forks(bit: u32, left: Roots, right: Roots) -> Roots { Roots::merge(bit,left,right) }
    pub fn open(count: u64, peaks: Vec<Hash>, root: Hash) -> Frontier {
        assert_eq!(peaks.len(),count.count_ones() as usize);
        let tree=Frontier{count,peaks};
        assert_eq!(tree.root(),root);
        tree
    }
}
use index::{Frontier,Hash,Roots};

const MAPPER: Hash = [0xe7,0x73,0xdf,0xf5,0x87,0x69,0x63,0xa2,0x55,0xa1,0x9c,0x40,0x23,0xe7,0xfa,0x39,
                      0x6a,0x24,0xaa,0xf5,0xa2,0x37,0xa6,0xf0,0x14,0x94,0x3f,0x03,0xac,0x87,0x7c,0x36];

pub fn source_id() -> Digest {
    let pin=option_env!("CT_SOURCE_IMAGE_ID").unwrap_or("54f05ff10f21971ad8caa92ed66feb53b3441385cab08ee89f9498264c220551");
    assert_eq!(pin.len(),64);
    let mut bytes=[0;32];
    for (i,result) in bytes.iter_mut().enumerate() {
        *result=u8::from_str_radix(&pin[2*i..2*i+2],16).unwrap();
    }
    Digest::from(bytes)
}

fn read<const N: usize>(input: &mut impl Read) -> [u8;N] {
    let mut bytes=[0;N];
    input.read_exact(&mut bytes).unwrap();
    bytes
}

fn word(input: &mut impl Read) -> usize { u32::from_le_bytes(read(input)) as usize }

fn key(input: &mut impl Read) -> Vec<u8> {
    let len=word(input);
    assert!((1..=1024).contains(&len));
    let mut bytes=vec![0;len];
    input.read_exact(&mut bytes).unwrap();
    assert!(index::valid_key(&bytes));
    bytes
}

fn old_frontier(input: &mut impl Read,count: u64,root: Hash) -> Frontier {
    let peaks=(0..count.count_ones()).map(|_|read(input)).collect();
    index::open(count,peaks,root)
}

fn append_ordinal(position: u64) -> Hash {
    let mut data=[0u8;9];
    data[1..].copy_from_slice(&position.to_be_bytes());
    index::hash(&data)
}

fn bind(position: u64, raw: Hash) -> Hash {
    let mut data=[0u8;41];
    data[0]=2;
    data[1..9].copy_from_slice(&position.to_be_bytes());
    data[9..].copy_from_slice(&raw);
    index::hash(&data)
}

fn seal(count: u64, root: Hash) -> Hash {
    let mut data=[0u8;41];
    data[0]=3;
    data[1..9].copy_from_slice(&count.to_be_bytes());
    data[9..].copy_from_slice(&root);
    index::hash(&data)
}

fn key_roots(k: &[u8], count: u64, native: Hash, bound: Hash) -> Roots {
    Roots {native:index::patricia_leaf(k,native), payload:index::patricia_leaf(k,seal(count,bound))}
}

struct Fold<T> { current: Option<T>, stack: Vec<(u32,T)> }
impl<T> Fold<T> {
    fn new() -> Self { Self{current:None,stack:Vec::new()} }
    fn push(&mut self, split: Option<u32>, value: T, mut merge: impl FnMut(u32,T,T)->T) {
        if let Some(depth)=split {
            assert!(depth<=8192);
            let mut left=self.current.take().unwrap();
            while self.stack.last().is_some_and(|x|x.0>depth) {
                let (d,first)=self.stack.pop().unwrap();
                left=merge(d,first,left);
            }
            assert!(self.stack.last().is_none_or(|x|x.0<depth));
            self.stack.push((depth,left));
        } else { assert!(self.current.is_none()); }
        self.current=Some(value);
    }
    fn finish(self, mut merge: impl FnMut(u32,T,T)->T) -> Option<T> {
        let mut current=self.current?;
        for (depth,left) in self.stack.into_iter().rev() {
            current=merge(depth,left,current);
        }
        Some(current)
    }
}

struct Group { key: Vec<u8>, positions: Vec<usize> }

fn local_groups(input: &mut impl Read, leaves: usize, expected_root: Hash) -> Vec<Group> {
    let count=word(input);
    assert!(count<=1<<21);
    let mut groups: Vec<Group>=Vec::with_capacity(count);
    let mut fold=Fold::new();
    let mut local_leaves=vec![None;leaves];
    for _ in 0..count {
        let k=key(input);
        let split=groups.last().map(|g|index::key_split(&g.key,&k));
        let entries=word(input);
        assert!(entries>0 && entries<=leaves);
        let mut positions=Vec::with_capacity(entries);
        let mut tree=Frontier::default();
        for _ in 0..entries {
            let p=word(input);
            assert!(p<leaves && positions.last().is_none_or(|&old|old<p));
            positions.push(p);
            tree.append(*local_leaves[p].get_or_insert_with(||append_ordinal(p as u64)));
        }
        fold.push(split,index::patricia_leaf(&k,tree.root()),index::patricia_fork);
        groups.push(Group{key:k,positions});
    }
    assert_eq!(fold.finish(index::patricia_fork).unwrap_or_else(||index::hash(&[])),expected_root);
    groups
}

struct Known { key: Vec<u8>, count: u64, native: Hash, bound: Hash }
struct Prefix { sample: usize, split: u32, side: u8 }
enum Atom { Hidden(Option<Prefix>), Known(Known) }
struct Old { atom: Atom, roots: Roots }
struct Partial { roots: Roots, sample: Option<usize>, opaque: Option<usize> }

fn padded(k: &[u8], byte: usize) -> u8 {
    k.get(byte).copied().unwrap_or(if byte==k.len() {0} else {255})
}

fn side(k: &[u8], split: u32) -> u8 {
    padded(k,(split/8) as usize) >> (7-split%8) & 1
}

fn close_partial(atoms: &mut [Old], split: u32, left: Partial, right: Partial) -> Partial {
    let sample=left.sample.or(right.sample).expect("expanded branch needs a real descendant");
    for (direction,subtree) in [(0,&left),(1,&right)] {
        if let Some(i)=subtree.opaque {
            atoms[i].atom=Atom::Hidden(Some(Prefix{sample,split,side:direction}));
        }
        if let Some(i)=subtree.sample {
            let Atom::Known(ref known)=atoms[i].atom else { panic!("missing path representative") };
            assert_eq!(side(&known.key,split),direction);
        }
    }
    Partial{roots:index::forks(split,left.roots,right.roots),sample:Some(sample),opaque:None}
}

fn read_cut(input: &mut impl Read, expected: Roots, size: u64, count: usize) -> (Vec<Old>, Vec<u32>) {
    assert!(count<=1<<22);
    let mut atoms=Vec::with_capacity(count);
    let mut splits=Vec::with_capacity(count.saturating_sub(1));
    let mut tree=Fold::new();
    for i in 0..count {
        let split=if i==0 {None} else {
            let b=word(input) as u32;
            splits.push(b);
            Some(b)
        };
        let (old,sample,opaque)=match read::<1>(input)[0] {
            0 => (Old{atom:Atom::Hidden(None),roots:Roots{native:read(input),payload:read(input)}},None,Some(i)),
            1 => {
                let k=key(input);
                let count=u64::from_be_bytes(read(input));
                assert!(count>0 && count<=size);
                let native=read(input);
                let bound=read(input);
                let roots=key_roots(&k,count,native,bound);
                (Old{atom:Atom::Known(Known{key:k,count,native,bound}),roots},Some(i),None)
            }
            _ => panic!("invalid cut token"),
        };
        let roots=old.roots;
        atoms.push(old);
        tree.push(split,Partial{roots,sample,opaque},|d,l,r|close_partial(&mut atoms,d,l,r));
    }
    let actual=match tree.finish(|d,l,r|close_partial(&mut atoms,d,l,r)) {
        None => Roots{native:index::hash(&[]),payload:index::hash(&[])},
        Some(result) => { assert!(result.sample.is_some()); result.roots }
    };
    assert_eq!(actual.native,expected.native);
    assert_eq!(actual.payload,expected.payload);
    (atoms,splits)
}

#[derive(Clone,Copy)]
enum Handle { Old(usize), New(usize) }
struct Bits<'a> { key: &'a [u8], prefix: Option<&'a Prefix> }
impl Bits<'_> {
    fn len(&self) -> usize {
        self.prefix.map_or((self.key.len()+1)*8, |p|p.split as usize+1)
    }
    fn byte(&self, i: usize) -> u8 {
        let original=padded(self.key,i);
        if let Some(p)=self.prefix {
            if p.split as usize/8==i {
                let mask=1u8<<(7-p.split%8);
                return (original & !mask) | (p.side<<(7-p.split%8));
            }
        }
        original
    }
}

fn descriptor<'a>(h: Handle, old: &'a [Old], groups: &'a [Group]) -> Bits<'a> {
    match h {
        Handle::New(i) => Bits{key:&groups[i].key,prefix:None},
        Handle::Old(i) => match &old[i].atom {
            Atom::Known(k) => Bits{key:&k.key,prefix:None},
            Atom::Hidden(Some(p)) => {
                let Atom::Known(k)=&old[p.sample].atom else {panic!("invalid representative")};
                Bits{key:&k.key,prefix:Some(p)}
            }
            _ => panic!("unbounded opaque item"),
        }
    }
}

fn ordered_split(left: Bits<'_>, right: Bits<'_>) -> u32 {
    let length=left.len().min(right.len());
    for i in 0..length.div_ceil(8) {
        let a=left.byte(i);
        let b=right.byte(i);
        let delta=a^b;
        if delta!=0 {
            let first=delta.leading_zeros();
            let depth=i as u32*8+first;
            assert!((depth as usize)<length && (a & (128>>first))==0);
            return depth;
        }
    }
    panic!("duplicate key or insertion inside an opaque prefix");
}

fn rewrite(input: &mut impl Read, old: &[Old], splits: &[u32], groups: &[Group], base: u64, raw: &[Hash]) -> Roots {
    let mut first=0;
    let mut next=0;
    let mut previous=None;
    let mut fold=Fold::new();
    let mut new_hashes=vec![None;raw.len()];
    while first<old.len() || next<groups.len() {
        let action=read::<1>(input)[0];
        let (handle,roots)=if action==0 {
            let handle=Handle::Old(first);
            let node=old[first].roots;
            first+=1;
            (handle,node)
        } else {
            assert!(action==1 || action==2);
            let group=&groups[next];
            let (handle,count,mut normal,mut bound)=if action==2 {
                let Atom::Known(k)=&old[first].atom else {panic!("cannot update an opaque node")};
                assert!(k.key==group.key);
                let handle=Handle::Old(first);
                first+=1;
                (handle,k.count,old_frontier(input,k.count,k.native),old_frontier(input,k.count,k.bound))
            } else {
                (Handle::New(next),0,Frontier::default(),Frontier::default())
            };
            for &local in &group.positions {
                let position=base.checked_add(local as u64).unwrap();
                let pair=new_hashes[local].get_or_insert_with(||(append_ordinal(position),bind(position,raw[local])));
                normal.append(pair.0);
                bound.append(pair.1);
            }
            next+=1;
            let count=count.checked_add(group.positions.len() as u64).unwrap();
            (handle,key_roots(&group.key,count,normal.root(),bound.root()))
        };
        let split=previous.map(|prev|match (prev,handle) {
            (Handle::Old(a),Handle::Old(b)) => { assert_eq!(a+1,b); splits[a] }
            _ => ordered_split(descriptor(prev,old,groups),descriptor(handle,old,groups)),
        });
        fold.push(split,roots,index::forks);
        previous=Some(handle);
    }
    fold.finish(index::forks).unwrap()
}

pub fn transition(mut input: impl Read, verify_source: impl FnOnce(&[u8;144])) -> Vec<u8> {
    assert_eq!(&read::<8>(&mut input),b"CTVW0002");
    let before=read::<104>(&mut input);
    let base=u64::from_be_bytes(before[..8].try_into().unwrap());
    let old_raw: Hash=before[8..40].try_into().unwrap();
    let old=Roots{native:before[40..72].try_into().unwrap(),payload:before[72..104].try_into().unwrap()};
    if base==0 { assert_eq!(old.native,index::hash(&[])); assert_eq!(old.payload,index::hash(&[])); }
    let source=read::<144>(&mut input);
    assert_eq!(&source[..8],b"CTVX0001");
    assert_eq!(source[8..40],MAPPER);
    let count=u64::from_be_bytes(source[40..48].try_into().unwrap());
    assert!(count>0 && count<=1<<20);
    let end=base.checked_add(count).unwrap();
    verify_source(&source);
    let mut chronological=old_frontier(&mut input,base,old_raw);
    let mut block=Frontier::default();
    let mut raw=Vec::with_capacity(count as usize);
    for _ in 0..count {
        let h=read(&mut input);
        chronological.append(h);
        block.append(h);
        raw.push(h);
    }
    assert_eq!(&block.root()[..],&source[48..80]);
    let groups=local_groups(&mut input,raw.len(),source[80..112].try_into().unwrap());
    let num_atoms=word(&mut input);
    let new=if groups.is_empty() {
        assert_eq!(num_atoms,0);
        old
    } else {
        let (atoms,splits)=read_cut(&mut input,old,base,num_atoms);
        rewrite(&mut input,&atoms,&splits,&groups,base,&raw)
    };
    assert_eq!(input.read(&mut [0u8;1]).unwrap(),0);
    let mut journal=Vec::with_capacity(248);
    journal.extend_from_slice(b"CTSTEP02");
    journal.extend_from_slice(&MAPPER);
    journal.extend_from_slice(&before);
    journal.extend_from_slice(&end.to_be_bytes());
    journal.extend_from_slice(&chronological.root());
    journal.extend_from_slice(&new.native);
    journal.extend_from_slice(&new.payload);
    journal
}
