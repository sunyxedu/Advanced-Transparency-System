use crate::wire::{h, hash, Hash};
use std::collections::BTreeMap;

struct Table {
    size: usize,
    nodes: Vec<Hash>,
}

impl Table {
    fn new(bits: u32, empty: &[Hash]) -> Self {
        let size = 1usize.checked_shl(bits).unwrap();
        let mut nodes = vec![empty[0]; size.checked_mul(2).unwrap()];
        for height in 1..=bits {
            let start = size >> height;
            nodes[start..2*start].fill(empty[height as usize]);
        }
        Self { size, nodes }
    }

    fn masked(&self, digit: usize, mut value: Hash) -> Hash {
        let mut at = self.size + digit;
        while at > 1 {
            let peer = &self.nodes[at ^ 1];
            value = if at & 1 == 0 { h(b"SpTab001", &[&value, peer]) }
                    else { h(b"SpTab001", &[peer, &value]) };
            at /= 2;
        }
        value
    }

    fn put(&mut self, digits: &[(usize, Hash)]) -> Hash {
        let mut nodes = Vec::with_capacity(digits.len());
        for &(d, value) in digits {
            let i = self.size + d;
            self.nodes[i] = value;
            nodes.push(i);
        }
        while nodes[0] > 1 {
            let mut distinct = 0;
            for j in 0..nodes.len() {
                let i = nodes[j] / 2;
                if distinct == 0 || nodes[distinct-1] != i {
                    self.nodes[i] = h(b"SpTab001", &[&self.nodes[2*i], &self.nodes[2*i+1]]);
                    nodes[distinct] = i;
                    distinct += 1;
                }
            }
            nodes.truncate(distinct);
        }
        self.nodes[1]
    }
}

struct Level {
    low: u32,
    width: u32,
    tables: BTreeMap<u64, Table>,
}

fn digit(s: u64, low: u32, b: u32) -> usize {
    ((s >> low) & ((1u64 << b)-1)) as usize
}

fn column(xs: &[Hash]) -> Hash {
    if xs.len()==1 { return xs[0]; }
    let n = 1usize << (xs.len()-1).ilog2();
    h(b"SpCol001", &[&column(&xs[..n]), &column(&xs[n..])])
}

fn columns(low_first: &[Hash]) -> Hash {
    let mut parts = Vec::new();
    let mut start: usize = 0;
    while start < low_first.len() {
        let end = (start + start.max(1)).min(low_first.len());
        parts.push(column(&low_first[start..end]));
        start = end;
    }
    parts.into_iter().rev().reduce(|r, l| h(b"SpCol001", &[&l, &r])).unwrap()
}

pub struct History {
    pub slots: u64,
    pub token: Hash,
    levels: Vec<Level>,
    empty: Vec<Hash>,
}

impl History {
    pub fn new(sentinel: Hash) -> Self {
        let nil = hash(b"SpNil001");
        let mut state = Self { slots: 0, token: nil, levels: Vec::new(), empty: vec![nil] };
        state.publish(0, &[(0, sentinel)]);
        state
    }

    fn table(&mut self, j: usize, prefix: u64) -> &mut Table {
        let width = self.levels[j].width;
        self.levels[j].tables.entry(prefix).or_insert_with(|| Table::new(width, &self.empty))
    }

    fn subtree(&mut self, epoch: u64, data: &[(u64,Hash)], depth: usize) -> Hash {
        let (sample, payload) = data[0];
        if depth == 0 {
            assert_eq!(data.len(), 1);
            return h(b"SpLeaf01", &[&epoch.to_be_bytes(), &sample.to_be_bytes(), &payload]);
        }
        let j = depth-1;
        let (low, width) = (self.levels[j].low, self.levels[j].width);
        let top = low+width;
        let prefix = sample.checked_shr(top).unwrap_or(0);
        let last = data[data.len()-1].0;
        assert_eq!(last.checked_shr(top).unwrap_or(0), prefix);
        if (sample >> low) != (last >> low) {
            let mut changes = Vec::new();
            for group in data.chunk_by(|a,b| (a.0 >> low) == (b.0 >> low)) {
                let value = self.subtree(epoch, group, j);
                changes.push((digit(group[0].0,low,width),value));
            }
            let root = self.table(j,prefix).put(&changes);
            return h(b"SpFork01", &[&epoch.to_be_bytes(), &(u64::from(top)).to_be_bytes(),
                &prefix.to_be_bytes(), &root]);
        }

        let nil = self.empty[0];
        let mut sections = Vec::new();
        let mut trail = Vec::new();
        let mut d = depth;
        let mut bottom = top;
        while d>0 {
            let i=d-1;
            let (z,b) = (self.levels[i].low,self.levels[i].width);
            if (sample >> z) != (last >> z) { break; }
            let p = sample.checked_shr(z+b).unwrap_or(0);
            let own = digit(sample,z,b);
            sections.push(self.table(i,p).masked(own,nil));
            trail.push((i,p,own));
            bottom=z;
            d=i;
        }
        let base=self.subtree(epoch,data,d);
        sections.reverse();
        let root=h(b"SpPath01",&[&epoch.to_be_bytes(), &u64::from(top).to_be_bytes(),
            &u64::from(bottom).to_be_bytes(), &sample.to_be_bytes(), &base, &columns(&sections)]);
        for (i,p,own) in trail {
            let value=if self.levels[i].low==bottom {base} else {root};
            self.table(i,p).put(&[(own,value)]);
        }
        root
    }

    pub fn publish(&mut self, epoch: u64, updates: &[(u64,Hash)]) {
        if updates.is_empty() { return; }
        let old_slots=self.slots;
        for &(s,_) in updates {
            assert!(s<=self.slots);
            if s==self.slots { self.slots=self.slots.checked_add(1).unwrap(); }
        }
        let required=(64-(self.slots-1).leading_zeros()).max(1);
        let mut z=self.levels.last().map_or(0,|level|level.low+level.width);
        while z<required {
            let b=32-(z+1).leading_zeros();
            while self.empty.len()<=b as usize {
                let prior=self.empty.last().unwrap();
                self.empty.push(h(b"SpTab001",&[prior,prior]));
            }
            let mut table=Table::new(b,&self.empty);
            if old_slots>0 {table.put(&[(0,self.token)]);}
            self.levels.push(Level{low:z,width:b,tables:BTreeMap::from([(0,table)])});
            z+=b;
        }
        self.token=self.subtree(epoch,updates,self.levels.len());
    }
}
