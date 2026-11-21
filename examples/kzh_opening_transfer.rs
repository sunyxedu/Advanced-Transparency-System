//! Compare materialized and regenerated Boolean KZH openings using only the public group parameters.
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::{PrimeField, UniformRand, Zero};
use ark_serialize::CanonicalSerialize;
use rand::{rngs::StdRng, RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

type Hash = [u8; 32];

#[path = "support/kzh_version_service.rs"]
mod version_service;

fn encoded(x: &impl CanonicalSerialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    x.serialize_compressed(&mut bytes).unwrap();
    bytes
}

fn hash(tag: &[u8], body: &[u8]) -> Hash {
    Sha256::new().chain_update(tag).chain_update(body).finalize().into()
}

fn join(left: Hash, right: Hash) -> Hash {
    Sha256::new().chain_update(b"comparison-shard-branch").chain_update(left).chain_update(right).finalize().into()
}

/// Figure 13's publicly available suffix bases and verification points.
struct Public {
    shard_bits: usize,
    digits: Vec<usize>,
    suffix_bits: Vec<usize>,
    bases: Vec<Vec<G1Affine>>,
    checks: Vec<Vec<G2Affine>>,
}

impl Public {
    fn setup(shard_bits: usize, digits: Vec<usize>, rng: &mut impl RngCore) -> Self {
        assert!(!digits.is_empty() && digits.iter().all(|&d| d > 0));
        let mut checks = Vec::new();
        let mut exponents = Vec::new();
        for &d in &digits {
            let powers: Vec<_> = (0..1 << d).map(|_| loop {
                let x = Fr::rand(rng);
                if !x.is_zero() { break x; }
            }).collect();
            checks.push(powers.iter().map(|x| (G2Projective::generator()*x).into_affine()).collect());
            exponents.push(powers);
        }
        let mut factors = vec![Fr::from(1u8)];
        let mut bases = Vec::new();
        let mut suffix_bits = vec![0; digits.len()+1];
        for j in (0..digits.len()).rev() {
            factors = exponents[j].iter().flat_map(|a| factors.iter().map(move |b| *a*b)).collect();
            bases.push(factors.iter().map(|x| (G1Projective::generator()*x).into_affine()).collect());
            suffix_bits[j] = digits[j]+suffix_bits[j+1];
        }
        bases.reverse();
        Self { shard_bits, digits, suffix_bits, bases, checks }
    }

    fn capacity(&self) -> usize { 1 << (self.shard_bits+self.suffix_bits[0]) }

    fn cell(&self, j: usize, prefix: usize, values: &[Fr]) -> G1Affine {
        let width = 1 << self.suffix_bits[j];
        let row = &values[prefix*width..(prefix+1)*width];
        row.iter().zip(&self.bases[j]).fold(G1Projective::zero(), |sum,(x,h)| {
            sum+h.mul_bigint(x.into_bigint())
        }).into_affine()
    }
}

fn shard_tree(roots: &[G1Affine]) -> Vec<Hash> {
    let n = roots.len();
    assert!(n.is_power_of_two());
    let mut nodes = vec![[0; 32]; 2*n];
    for (i,r) in roots.iter().enumerate() { nodes[n+i] = hash(b"comparison-value-shard",&encoded(r)); }
    for i in (1..n).rev() { nodes[i] = join(nodes[2*i],nodes[2*i+1]); }
    nodes
}

#[derive(Clone, PartialEq, Eq)]
struct Opening {
    shard: G1Affine,
    path: Vec<Hash>,
    vectors: Vec<Vec<G1Affine>>,
    scalars: Vec<Fr>,
}

impl Opening {
    fn create(p: &Public, index: usize, values: &[Fr], roots: &[G1Affine], tree: &[Hash],
              mut get: impl FnMut(usize,usize) -> G1Affine) -> Self {
        let shard = index >> p.suffix_bits[0];
        let mut at = roots.len()+shard;
        let mut path = Vec::new();
        while at > 1 { path.push(tree[at^1]); at >>= 1; }
        let mut vectors = Vec::new();
        for (j,&d) in p.digits.iter().enumerate().take(p.digits.len()-1) {
            let start = (index >> p.suffix_bits[j]) << d;
            vectors.push((start..start+(1 << d)).map(|cell| get(j+1,cell)).collect());
        }
        let last = p.suffix_bits[p.digits.len()-1];
        let begin = (index >> last) << last;
        Self { shard:roots[shard], path, vectors, scalars:values[begin..begin+(1 << last)].to_vec() }
    }

    fn verify(&self,p: &Public,root: Hash,index: usize,want: Fr) -> bool {
        if index >= p.capacity() || self.path.len()!=p.shard_bits || self.vectors.len()+1!=p.digits.len() {
            return false;
        }
        let mut pos = index >> p.suffix_bits[0];
        let mut h = hash(b"comparison-value-shard",&encoded(&self.shard));
        for &sibling in &self.path {
            h = if pos&1==0 { join(h,sibling) } else { join(sibling,h) };
            pos >>= 1;
        }
        if h != root { return false; }
        let mut parent = self.shard;
        for (j,children) in self.vectors.iter().enumerate() {
            let n = 1 << p.digits[j];
            if children.len()!=n { return false; }
            let g1 = children.iter().copied().chain([(-parent.into_group()).into_affine()]);
            let g2 = p.checks[j].iter().copied().chain([G2Affine::generator()]);
            if !Bls12_381::multi_pairing(g1,g2).is_zero() { return false; }
            parent = children[(index >> p.suffix_bits[j+1]) & (n-1)];
        }
        let j = p.digits.len()-1;
        let n = 1 << p.digits[j];
        self.scalars.len()==n && self.scalars[index & (n-1)]==want && p.cell(j,0,&self.scalars)==parent
    }

    fn bytes(&self) -> Vec<u8> {
        let mut body = encoded(&self.shard);
        for h in &self.path { body.extend_from_slice(h); }
        for row in &self.vectors { for x in row { body.extend_from_slice(&encoded(x)); } }
        for x in &self.scalars { body.extend_from_slice(&encoded(x)); }
        body
    }
}

#[derive(Clone)]
struct Eager {
    values: Vec<Fr>,
    aux: Vec<Vec<G1Affine>>,
}

impl Eager {
    fn new(p: &Public,values: Vec<Fr>) -> Self {
        assert_eq!(values.len(),p.capacity());
        let aux = (0..p.digits.len()).map(|j| {
            (0..values.len() >> p.suffix_bits[j]).map(|prefix| p.cell(j,prefix,&values)).collect()
        }).collect();
        Self { values,aux }
    }

    fn apply(&mut self,p: &Public,batch: &[(usize,Fr)]) -> usize {
        let mut changed = vec![BTreeMap::<usize,G1Projective>::new();p.digits.len()];
        for &(i,value) in batch {
            let delta = value-self.values[i];
            self.values[i] = value;
            for (j,changes) in changed.iter_mut().enumerate() {
                let bits = p.suffix_bits[j];
                let term = p.bases[j][i & ((1 << bits)-1)].mul_bigint(delta.into_bigint());
                *changes.entry(i >> bits).or_default() += term;
            }
        }
        let count = changed.iter().map(BTreeMap::len).sum();
        for (level,changes) in self.aux.iter_mut().zip(changed) {
            for (i,delta) in changes { level[i] = (level[i]+delta).into_affine(); }
        }
        count
    }

    fn open(&self,p: &Public,i: usize) -> (Hash,Opening) {
        let tree = shard_tree(&self.aux[0]);
        (tree[1],Opening::create(p,i,&self.values,&self.aux[0],&tree,|j,k| self.aux[j][k]))
    }
}

/// Regenerate a checkpoint and precisely its requested suffix commitments; no setup exponents.
fn from_events(p: &Public,initial: &[Fr],events: &[Vec<(usize,Fr)>],i: usize) -> (Hash,Opening) {
    let mut values = initial.to_vec();
    for batch in events { for &(key,v) in batch { values[key] = v; } }
    let roots: Vec<_> = (0..1 << p.shard_bits).map(|s| p.cell(0,s,&values)).collect();
    let tree = shard_tree(&roots);
    (tree[1],Opening::create(p,i,&values,&roots,&tree,|j,k| p.cell(j,k,&values)))
}

fn main() {
    let options: Vec<_> = std::env::args().skip(1).collect();
    if !options.is_empty() {
        version_service::command(&options).unwrap();
        return;
    }
    let mut rng = StdRng::seed_from_u64(23869);
    let mut reads = 0;
    let mut written = 0;
    for (s,ds) in [(0,vec![1,2]),(2,vec![2,1]),(1,vec![1,1,2])] {
        let p = Public::setup(s,ds,&mut rng);
        let init: Vec<_> = (0..p.capacity()).map(|_| Fr::rand(&mut rng)).collect();
        let mut eager = Eager::new(&p,init.clone());
        let mut states = vec![eager.clone()];
        let mut events = Vec::new();
        for step in 0..5 {
            let batch: Vec<_> = (0..4).map(|j| ((step*5+j*j)%p.capacity(),Fr::rand(&mut rng))).collect();
            written += eager.apply(&p,&batch);
            events.push(batch);
            states.push(eager.clone());
        }
        for (t,pin) in states.iter().enumerate().rev() {
            for i in 0..p.capacity() {
                let (root,a) = pin.open(&p,i);
                let (old,b) = from_events(&p,&init,&events[..t],i);
                assert_eq!(root,old);
                assert_eq!(a.bytes(),b.bytes());
                assert!(b.verify(&p,old,i,pin.values[i]));
                reads += 1;
            }
        }
    }
    println!("{{\"historical_pairing_checks\":{reads},\"coalesced_auxiliary_writes\":{written}}}");
}
