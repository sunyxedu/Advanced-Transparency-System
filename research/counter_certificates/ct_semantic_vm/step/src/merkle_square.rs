use crate::index::{hash, Hash};

#[derive(Clone, Copy)]
pub enum Algorithm { Shake, Sha }

impl Algorithm {
    fn digest(self, input: &[u8]) -> Hash {
        if let Self::Sha = self {
            return hash(input);
        }
        const RATE: usize = 168;
        let mut state = [0u64; 25];
        let mut blocks = input.chunks_exact(RATE);
        let mut permute = |block: &[u8]| {
            for (word, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
                *word ^= u64::from_le_bytes(bytes.try_into().unwrap());
            }
            #[cfg(target_os = "zkvm")]
            risc0_zkvm::guest::env::risc0_keccak_update(&mut state);
            #[cfg(not(target_os = "zkvm"))]
            panic!("the SHAKE reference requires the guest Keccak accelerator");
        };
        for block in &mut blocks {
            permute(block);
        }
        let tail = blocks.remainder();
        let mut final_block = [0; RATE];
        final_block[..tail.len()].copy_from_slice(tail);
        final_block[tail.len()] = 0x1f;
        final_block[RATE-1] |= 0x80;
        permute(&final_block);
        let mut output = [0; 32];
        for (dest, word) in output.chunks_exact_mut(8).zip(state) {
            dest.copy_from_slice(&word.to_le_bytes());
        }
        output
    }
}

pub struct Entry {
    route: Hash,
    content: Hash,
    position: u32,
}

fn bits(key: &Hash, start: u16, end: u16) -> Vec<u8> {
    (start..end).map(|i|(key[usize::from(i/8)] >> (7-i%8)) & 1).collect()
}

fn common(a: &Hash, b: &Hash) -> u16 {
    for (i, (&x,&y)) in a.iter().zip(b).enumerate() {
        if x!=y {
            return (8*i) as u16 + (x^y).leading_zeros() as u16;
        }
    }
    256
}

impl Entry {
    pub fn new(h: Algorithm, key: &Hash, value: &[u8], position: u32) -> Self {
        let mut message = key.to_vec();
        message.extend_from_slice(value);
        message.extend_from_slice(&position.to_le_bytes());
        Self { route: h.digest(key), content: h.digest(&message), position }
    }

    fn leaf(&self, h: Algorithm) -> Hash {
        let mut message = bits(&self.route,0,256);
        message.extend_from_slice(&self.content);
        h.digest(&message)
    }
}

struct Node { first: usize, end: usize, depth: u16, children: Option<(usize,usize)> }

fn branch(nodes: &mut Vec<Node>, depth: u16, left: usize, right: usize) -> usize {
    let i = nodes.len();
    nodes.push(Node { first: nodes[left].first, end: nodes[right].end, depth, children: Some((left,right)) });
    i
}

fn prefix_root(h: Algorithm, entries: &[Entry], order: &[usize]) -> Hash {
    let mut stack: Vec<(u16,usize)> = Vec::new();
    let mut nodes = Vec::new();
    let mut first = 0;
    let mut last = 0;
    while first < order.len() {
        let route = &entries[order[first]].route;
        let mut end = first+1;
        while end<order.len() && entries[order[end]].route==*route {
            end+=1;
        }
        if first!=0 {
            let depth=common(&entries[order[first-1]].route,route);
            while stack.last().is_some_and(|s|s.0>depth) {
                let (d,left)=stack.pop().unwrap();
                last=branch(&mut nodes,d,left,last);
            }
            assert!(stack.last().is_none_or(|s|s.0<depth));
            stack.push((depth,last));
        }
        last=nodes.len();
        nodes.push(Node { first,end,depth:256,children:None });
        first=end;
    }
    while let Some((depth,left))=stack.pop() {
        last=branch(&mut nodes,depth,left,last);
    }
    // Branches depend on the edge prefix measured from their parent; all real nodes fit in 256 levels.
    fn finish(h:Algorithm, nodes:&[Node], i:usize, start:u16, entries:&[Entry], order:&[usize]) -> Hash {
        let v=&nodes[i];
        let mut message=bits(&entries[order[v.first]].route,start,v.depth);
        if let Some((left,right))=v.children {
            message.extend_from_slice(&finish(h,nodes,left,v.depth,entries,order));
            message.extend_from_slice(&finish(h,nodes,right,v.depth,entries,order));
        } else {
            for &j in &order[v.first..v.end] {
                message.extend_from_slice(&entries[j].content);
                message.extend_from_slice(&entries[j].position.to_le_bytes());
            }
        }
        h.digest(&message)
    }
    let root=finish(h,&nodes,last,0,entries,order);
    if nodes[last].depth==0 { root } else { h.digest(&root) }
}

fn perfect(h:Algorithm,entries:&[Entry],first:usize,n:usize) -> (Hash,Vec<usize>) {
    if n==1 {
        return (entries[first].leaf(h),vec![first]);
    }
    let (left,a)=perfect(h,entries,first,n/2);
    let (right,b)=perfect(h,entries,first+n/2,n/2);
    merge_peaks(h,entries,left,&a,right,&b)
}

fn merge_peaks(h:Algorithm,entries:&[Entry],left:Hash,a:&[usize],right:Hash,b:&[usize])->(Hash,Vec<usize>) {
    let mut order=Vec::with_capacity(a.len()+b.len());
    let (mut i,mut j)=(0,0);
    while i<a.len() && j<b.len() {
        if entries[a[i]].route<=entries[b[j]].route {
            order.push(a[i]);
            i+=1;
        } else {
            order.push(b[j]);
            j+=1;
        }
    }
    order.extend_from_slice(&a[i..]);
    order.extend_from_slice(&b[j..]);
    let mut message=[0;96];
    message[..32].copy_from_slice(&left);
    message[32..64].copy_from_slice(&right);
    message[64..].copy_from_slice(&prefix_root(h,entries,&order));
    (h.digest(&message),order)
}

/// A completed chronological node is built once from its children's sorted full routes.
pub struct Online {
    algorithm:Algorithm,
    entries:Vec<Entry>,
    peaks:Vec<(Hash,Vec<usize>)>,
}

impl Online {
    pub fn new(algorithm:Algorithm)->Self {Self{algorithm,entries:Vec::new(),peaks:Vec::new()}}
    pub fn len(&self)->u32 {u32::try_from(self.entries.len()).unwrap()}
    pub fn append(&mut self,key:&Hash,value:&[u8]){
        let pos=self.len();
        pos.checked_add(1).unwrap();
        let entry=Entry::new(self.algorithm,key,value,pos);
        let mut leaf=(entry.leaf(self.algorithm),vec![pos as usize]);
        self.entries.push(entry);
        while self.peaks.last().is_some_and(|(_,order)|order.len()==leaf.1.len()) {
            let (old,order)=self.peaks.pop().unwrap();
            leaf=merge_peaks(self.algorithm,&self.entries,old,&order,leaf.0,&leaf.1);
        }
        self.peaks.push(leaf);
    }
    pub fn peak_hashes(&self)->impl Iterator<Item=&Hash> {self.peaks.iter().map(|p|&p.0)}
}

pub fn roots(h:Algorithm,entries:&[Entry]) -> Vec<Hash> {
    let mut result=Vec::new();
    let mut first=0;
    while first<entries.len() {
        let n=1usize << (entries.len()-first).ilog2();
        result.push(perfect(h,entries,first,n).0);
        first+=n;
    }
    result
}
