//! Finite multiply-shift FKS layouts with shared coefficient pools and capped
//! unary selectors. Inputs are chronological distinct source representatives.
//! A descriptor authenticates a function, not the source set: full log replay
//! and genuine in-interval owner proofs are separate protocol obligations.
use std::mem::size_of;
use crate::{Hash, RepresentativeIndex, ImplicitInverseIndex, InverseQueryWork};
use crate::shared_seed_bits::{self as bits, Bits, Tree, hash, word_bytes, next_power};
pub use crate::shared_seed_bits::{SharedSeedBitRoot, SharedSeedBitProof, SharedSeedHashWork};

pub type SharedSeedCoefficient = [u64;4];
const CAPACITY: u8 = 1;
const SELECTOR: u8 = 2;
const OCCUPIED: u8 = 3;
const POOL: u8 = 4;
const SMALL_LIMIT: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedSeedEntry { pub key: Hash, pub position: usize }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedSeedError { Input, Size, Coefficient, PrimaryLimit, PoolLimit, Recipe, Helper }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SharedSeedWork {
    pub coefficient_requests: usize,
    pub coefficient_draws: usize,
    pub primary_trials: usize,
    pub primary_key_evaluations: usize,
    pub initialized_bucket_cells: usize,
    pub pool_trials: usize,
    pub cleared_secondary_slots: usize,
    pub secondary_key_evaluations: usize,
    pub rejected_primary_profiles: usize,
    pub rejected_pool_limits: usize,
    pub rejected_unary_caps: usize,
    pub hashes: SharedSeedHashWork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedSeedFailure { pub error: SharedSeedError, pub work: SharedSeedWork }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedSeedDraw { Primary { attempt: usize }, Secondary { attempt: usize, index: usize } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedSeedLimits { pub primary: usize, pub pools: usize }
impl SharedSeedLimits {
    /// Summable failure caps for deterministic table ordinal >=1, assuming fresh
    /// independent uniform odd coefficient words. This does not validate RNGs.
    pub fn lifetime(ordinal: usize, failure_bits: usize) -> Option<Self> {
        if ordinal == 0 { return None; }
        let log = usize::BITS-ordinal.leading_zeros(); // ceil(log2(ordinal+1))
        let cap = failure_bits.checked_add(2*(log as usize))?.checked_add(2)?;
        Some(Self { primary:cap,pools:cap })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedSeedRoot {
    pub distinct: usize,
    pub primary: SharedSeedCoefficient,
    pub pool_count: usize,
    pub pool_root: Hash,
    pub capacity: SharedSeedBitRoot,
    pub selector: SharedSeedBitRoot,
    pub occupied: SharedSeedBitRoot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SharedSeedDescriptor { Small(Vec<Hash>), Large(SharedSeedRoot) }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SharedSeedRecipe {
    Small,
    Large { primary: SharedSeedCoefficient, pool: Vec<SharedSeedCoefficient>,
            selector_bits: usize, selector_words: Vec<u64> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedSeedSecondaryProof {
    pub markers: [SharedSeedBitProof;2],
    pub coefficient: SharedSeedCoefficient,
    pub siblings: Vec<Hash>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedSeedEvaluationProof {
    pub capacity: [SharedSeedBitProof;2],
    pub secondary: Option<SharedSeedSecondaryProof>,
    pub occupied: Option<SharedSeedBitProof>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SharedSeedMemory {
    pub header_bytes: usize,
    pub heap_bytes: usize,
    pub select_heap_bytes: usize,
    pub bit_field_bits: usize,
    pub pool_coefficients: usize,
    pub representative_bits: usize,
    pub inverse_bits: usize,
}

/// All four limbs participate; reducing a 256-bit key to one limb first would
/// invalidate the universal-family bound for arbitrary distinct native keys.
fn multiplied(key: Hash, coefficient: SharedSeedCoefficient) -> [u64;4] {
    let input: [u64;4] = std::array::from_fn(|i| u64::from_le_bytes(key[8*i..8*i+8].try_into().unwrap()));
    let mut result = [0u64;4];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4-i {
            let t = input[i] as u128*coefficient[j] as u128+result[i+j] as u128+carry;
            result[i+j] = t as u64; carry = t >> 64;
        }
    }
    result
}

pub fn shared_seed_hash(key: Hash, coefficient: SharedSeedCoefficient, output_bits: u32) -> Option<usize> {
    if coefficient[0]&1 == 0 || output_bits > usize::BITS.min(64) { return None; }
    if output_bits == 0 { return Some(0); }
    usize::try_from(multiplied(key,coefficient)[3] >> (64-output_bits)).ok()
}

fn log(n: usize) -> u32 { usize::BITS-n.saturating_sub(1).leading_zeros() }
fn capacity(n: usize) -> Option<usize> {
    if n <= 1 { Some(n) } else { next_power(n.checked_mul(n-1)?.checked_mul(2)?) }
}

fn valid_entries(span: usize, entries: &[SharedSeedEntry]) -> bool {
    span > 0 && !entries.is_empty() && entries.len() <= span && entries.last().unwrap().position < span
        && entries.windows(2).all(|p| p[0].position < p[1].position)
}

fn geometry(root: SharedSeedRoot) -> Option<usize> {
    let d = root.distinct;
    if d <= SMALL_LIMIT || root.primary[0]&1 == 0 { return None; }
    let b = next_power(d)?;
    let t = root.occupied.bit_len;
    if t < d || t > d.checked_mul(24)? || root.occupied.ones != d
        || root.pool_count > 4+log(b) as usize
        || root.capacity.ones != b.checked_add(1)? || root.capacity.bit_len != t.checked_add(b)?.checked_add(1)?
        || root.selector.ones != b.checked_add(1)? || root.selector.bit_len < b.checked_add(1)?
        || root.selector.bit_len > b.checked_mul(8)?.checked_add(1)? { return None; }
    Some(b)
}

fn pool_leaf(context: Hash, count: usize, index: usize, a: SharedSeedCoefficient, work: &mut SharedSeedHashWork) -> Hash {
    hash(context,POOL,0,&[count,index],&word_bytes(&a),work)
}

#[derive(Debug)]
struct Layout {
    root: SharedSeedRoot,
    pool: Vec<SharedSeedCoefficient>,
    pool_tree: Tree,
    capacity: Bits,
    selector: Bits,
    occupied: Bits,
}
impl Layout {
    fn new(context: Hash, d: usize, primary: SharedSeedCoefficient, pool: Vec<SharedSeedCoefficient>,
           capacities: &[usize], selectors: &[usize], mut occupied: Vec<usize>, work: &mut SharedSeedHashWork) -> Option<Self> {
        let mut boundary = vec![0usize];
        for &n in capacities { boundary.push(boundary.last()?.checked_add(n)?.checked_add(1)?); }
        let t = boundary.last()?.checked_sub(capacities.len())?;
        let capacity = Bits::new(context,CAPACITY,boundary.last()?.checked_add(1)?,boundary,work)?;
        let mut markers = vec![0usize];
        for &n in selectors { markers.push(markers.last()?.checked_add(n)?.checked_add(1)?); }
        let selector = Bits::new(context,SELECTOR,markers.last()?.checked_add(1)?,markers,work)?;
        // Linear occupancy construction; no comparison sort of d full words.
        let mut flags = vec![false;t];
        for p in occupied.drain(..) { if p >= t || flags[p] { return None; } flags[p] = true; }
        occupied.extend(flags.iter().enumerate().filter_map(|(p,&one)| one.then_some(p)));
        let occupied = Bits::new(context,OCCUPIED,t,occupied,work)?;
        let leaves = pool.iter().enumerate().map(|(i,&a)| pool_leaf(context,pool.len(),i,a,work)).collect();
        let pool_tree = Tree::new(context,POOL,leaves,work)?;
        let root = SharedSeedRoot { distinct:d,primary,pool_count:pool.len(),pool_root:pool_tree.root(),
            capacity:capacity.root,selector:selector.root,occupied:occupied.root };
        geometry(root)?;
        Some(Self { root,pool,pool_tree,capacity,selector,occupied })
    }
    fn slot(&self, key: Hash) -> Option<(Option<usize>,bool)> {
        let b = next_power(self.root.distinct)?;
        let i = shared_seed_hash(key,self.root.primary,log(b))?;
        let base = self.capacity.select(i)?.checked_sub(i)?;
        let end = self.capacity.select(i+1)?.checked_sub(i+1)?;
        let c = end.checked_sub(base)?;
        if c == 0 { return Some((None,false)); }
        let local = if c == 1 { 0 } else {
            let j = self.selector.select(i+1)?.checked_sub(self.selector.select(i)?)?.checked_sub(1)?;
            shared_seed_hash(key,*self.pool.get(j)?,log(c))?
        };
        let slot = base.checked_add(local)?;
        Some((Some(slot),self.occupied.bit(slot)?))
    }
    fn heap(&self) -> usize {
        self.pool.capacity()*size_of::<SharedSeedCoefficient>()+self.pool_tree.heap()
            +self.capacity.heap()+self.selector.heap()+self.occupied.heap()
    }
}

#[derive(Debug)]
struct Large { layout: Layout, representatives: RepresentativeIndex, inverse: ImplicitInverseIndex }
#[derive(Debug)]
enum Contents { Small(Vec<Hash>), Large(Box<Large>) }
#[derive(Debug)]
pub struct SharedSeedTable { contents: Contents }

fn draw(kind: SharedSeedDraw, sampler: &mut impl FnMut(SharedSeedDraw) -> Option<SharedSeedCoefficient>,
        work: &mut SharedSeedWork) -> Result<SharedSeedCoefficient,SharedSeedError> {
    work.coefficient_requests += 1;
    let a = sampler(kind).ok_or(SharedSeedError::Coefficient)?;
    work.coefficient_draws += 1;
    if a[0]&1 == 0 { return Err(SharedSeedError::Coefficient); }
    Ok(a)
}

fn assignment(entries: &[SharedSeedEntry], limits: SharedSeedLimits,
              sampler: &mut impl FnMut(SharedSeedDraw) -> Option<SharedSeedCoefficient>, work: &mut SharedSeedWork)
              -> Result<(SharedSeedCoefficient,Vec<SharedSeedCoefficient>,Vec<usize>,Vec<usize>,Vec<usize>),SharedSeedError> {
    let d = entries.len(); let b = next_power(d).ok_or(SharedSeedError::Size)?;
    d.checked_mul(24).and_then(|t| t.checked_add(b)).ok_or(SharedSeedError::Size)?;
    let mut groups = vec![Vec::new();b];
    let mut selected = None;
    for attempt in 0..limits.primary {
        let primary = draw(SharedSeedDraw::Primary { attempt },sampler,work)?;
        work.primary_trials += 1; work.initialized_bucket_cells += b;
        for group in &mut groups { group.clear(); }
        for (i,e) in entries.iter().enumerate() {
            let bucket = shared_seed_hash(e.key,primary,log(b)).ok_or(SharedSeedError::Size)?;
            groups[bucket].push(i); work.primary_key_evaluations += 1;
        }
        let q = groups.iter().try_fold(0usize,|a,g| g.len().checked_mul(g.len()).and_then(|x| a.checked_add(x)));
        if q.is_some_and(|q| q <= 6*d) { selected = Some(primary); break; }
        work.rejected_primary_profiles += 1;
    }
    let primary = selected.ok_or(SharedSeedError::PrimaryLimit)?;
    let caps: Vec<usize> = groups.iter().map(|g| capacity(g.len()).ok_or(SharedSeedError::Size)).collect::<Result<_,_>>()?;
    let mut offsets = Vec::with_capacity(b); let mut total = 0;
    for &c in &caps { offsets.push(total); total += c; }
    if total > 24*d { return Err(SharedSeedError::Size); }
    let mut scratch = vec![false;*caps.iter().max().unwrap()];
    work.cleared_secondary_slots += scratch.len();
    let pool_limit = 4+log(b) as usize;
    for attempt in 0..limits.pools {
        work.pool_trials += 1; work.initialized_bucket_cells += b;
        let mut active: Vec<usize> = groups.iter().enumerate().filter_map(|(i,g)| (g.len()>1).then_some(i)).collect();
        let mut selectors = vec![0usize;b]; let mut pool = Vec::new();
        for index in 0..pool_limit {
            if active.is_empty() { break; }
            let a = draw(SharedSeedDraw::Secondary { attempt,index },sampler,work)?;
            pool.push(a);
            let mut at = 0;
            while at < active.len() {
                let bucket = active[at]; let c = caps[bucket];
                scratch[..c].fill(false); work.cleared_secondary_slots += c;
                let mut unique = true;
                for &entry in &groups[bucket] {
                    let slot = shared_seed_hash(entries[entry].key,a,log(c)).ok_or(SharedSeedError::Size)?;
                    work.secondary_key_evaluations += 1;
                    if scratch[slot] { unique = false; break; }
                    scratch[slot] = true;
                }
                if unique { selectors[bucket] = index; active.swap_remove(at); }
                else { at += 1; }
            }
        }
        if !active.is_empty() { work.rejected_pool_limits += 1; continue; }
        let j = selectors.iter().try_fold(b,|a,&v| a.checked_add(v)).ok_or(SharedSeedError::Size)?;
        if j > 8*b { work.rejected_unary_caps += 1; continue; }
        let mut occupied = Vec::with_capacity(d);
        for i in 0..b { for &entry in &groups[i] {
            let local = if caps[i] == 1 { 0 } else {
                shared_seed_hash(entries[entry].key,pool[selectors[i]],log(caps[i])).ok_or(SharedSeedError::Size)?
            };
            occupied.push(offsets[i]+local);
        } }
        return Ok((primary,pool,caps,selectors,occupied));
    }
    Err(SharedSeedError::PoolLimit)
}

impl SharedSeedTable {
    pub fn build(context: Hash, span: usize, entries: &[SharedSeedEntry], limits: SharedSeedLimits,
                 mut sampler: impl FnMut(SharedSeedDraw) -> Option<SharedSeedCoefficient>)
                 -> Result<(Self,SharedSeedWork),SharedSeedFailure> {
        let mut work = SharedSeedWork::default();
        let result = (|| {
            if !valid_entries(span,entries) { return Err(SharedSeedError::Input); }
            if entries.len() <= SMALL_LIMIT {
                let mut keys: Vec<Hash> = entries.iter().map(|e| e.key).collect(); keys.sort_unstable();
                if keys.windows(2).any(|p| p[0] == p[1]) { return Err(SharedSeedError::Input); }
                return Ok(Self { contents:Contents::Small(keys) });
            }
            let (primary,pool,caps,selectors,occupied) = assignment(entries,limits,&mut sampler,&mut work)?;
            let layout = Layout::new(context,entries.len(),primary,pool,&caps,&selectors,occupied,&mut work.hashes)
                .ok_or(SharedSeedError::Helper)?;
            let representatives = RepresentativeIndex::new(span,entries.iter().map(|e| e.position).collect())
                .map_err(|_| SharedSeedError::Helper)?.0;
            let stride = log(entries.len()+1) as usize;
            let inverse = ImplicitInverseIndex::new(entries.len(),stride,|r| {
                let (slot,occupied) = layout.slot(entries.get(r)?.key)?;
                if !occupied { return None; }
                layout.occupied.rank(slot?)
            }).map_err(|_| SharedSeedError::Helper)?.0;
            Ok(Self { contents:Contents::Large(Box::new(Large { layout,representatives,inverse })) })
        })();
        result.map(|table| (table,work)).map_err(|error| SharedSeedFailure { error,work })
    }
    pub fn descriptor(&self) -> SharedSeedDescriptor {
        match &self.contents {
            Contents::Small(keys) => SharedSeedDescriptor::Small(keys.clone()),
            Contents::Large(table) => SharedSeedDescriptor::Large(table.layout.root),
        }
    }
    pub fn recipe(&self) -> SharedSeedRecipe {
        match &self.contents {
            Contents::Small(_) => SharedSeedRecipe::Small,
            Contents::Large(table) => SharedSeedRecipe::Large { primary:table.layout.root.primary,
                pool:table.layout.pool.clone(),selector_bits:table.layout.selector.root.bit_len,
                selector_words:table.layout.selector.packed.clone() },
        }
    }
    pub fn evaluate(&self, key: Hash) -> Option<(Option<usize>,bool)> {
        match &self.contents {
            Contents::Small(keys) => Some((keys.iter().position(|k| *k == key),keys.contains(&key))),
            Contents::Large(table) => table.layout.slot(key),
        }
    }
    pub fn prove_evaluation(&self, key: Hash) -> Option<SharedSeedEvaluationProof> {
        let Contents::Large(table) = &self.contents else { return None; };
        let l = &table.layout; let b = next_power(l.root.distinct)?;
        let i = shared_seed_hash(key,l.root.primary,log(b))?;
        let capacity = [l.capacity.marker(i)?,l.capacity.marker(i+1)?];
        let c = capacity[1].position.checked_sub(capacity[0].position)?.checked_sub(1)?;
        let secondary = if c <= 1 { None } else {
            let markers = [l.selector.marker(i)?,l.selector.marker(i+1)?];
            let j = markers[1].position.checked_sub(markers[0].position)?.checked_sub(1)?;
            Some(SharedSeedSecondaryProof { markers,coefficient:*l.pool.get(j)?,siblings:l.pool_tree.open(j)? })
        };
        let occupied = match l.slot(key)?.0 { None => None,Some(slot) => Some(l.occupied.open(slot)?) };
        Some(SharedSeedEvaluationProof { capacity,secondary,occupied })
    }
    /// Source positions here are local to the input interval. The caller must
    /// authenticate the resulting Event and enforce that interval's bounds.
    pub fn owner(&self, slot: usize, mut key_at: impl FnMut(usize) -> Option<Hash>) -> Option<(usize,InverseQueryWork)> {
        let Contents::Large(table) = &self.contents else { return None; };
        let l = &table.layout;
        if !l.occupied.bit(slot)? { return None; }
        let ordinal = l.occupied.rank(slot)?;
        let (r,work) = table.inverse.invert(ordinal,|r| {
            let key = key_at(table.representatives.select(r)?)?;
            let (slot,occupied) = l.slot(key)?;
            if !occupied { return None; }
            l.occupied.rank(slot?)
        })?;
        Some((table.representatives.select(r)?,work))
    }
    pub fn memory(&self) -> SharedSeedMemory {
        let mut result = SharedSeedMemory { header_bytes:size_of::<Self>(),..Default::default() };
        match &self.contents {
            Contents::Small(keys) => result.heap_bytes = keys.capacity()*size_of::<Hash>(),
            Contents::Large(t) => {
                let l = &t.layout; let reps = t.representatives.memory(); let inv = t.inverse.memory();
                result.heap_bytes = size_of::<Large>()+l.heap()+reps.heap_bytes+inv.heap_bytes;
                result.select_heap_bytes = l.capacity.select_heap()+l.selector.select_heap()+l.occupied.select_heap();
                result.bit_field_bits = l.root.capacity.bit_len+l.root.selector.bit_len+l.root.occupied.bit_len;
                result.pool_coefficients = l.pool.len();
                result.representative_bits = reps.low_bits+reps.select_payload_bits;
                result.inverse_bits = inv.mark_bits+inv.pointer_bits+inv.rank_entries*usize::BITS as usize;
            }
        }
        result
    }
}

/// Rebuilds a descriptor from the auditor's own chronological representatives.
/// Accepted-recipe validation is deterministic; it need not replay rejected
/// random draws. No producer table, full permutation, or inverse is read.
pub fn replay_shared_seed(context: Hash, span: usize, own: &[SharedSeedEntry], recipe: &SharedSeedRecipe)
    -> Result<(SharedSeedDescriptor,SharedSeedHashWork),SharedSeedError>
{
    if !valid_entries(span,own) { return Err(SharedSeedError::Input); }
    let mut work = SharedSeedHashWork::default();
    if own.len() <= SMALL_LIMIT {
        if *recipe != SharedSeedRecipe::Small { return Err(SharedSeedError::Recipe); }
        let mut keys: Vec<_> = own.iter().map(|e| e.key).collect(); keys.sort_unstable();
        if keys.windows(2).any(|p| p[0] == p[1]) { return Err(SharedSeedError::Input); }
        return Ok((SharedSeedDescriptor::Small(keys),work));
    }
    let SharedSeedRecipe::Large { primary,pool,selector_bits,selector_words } = recipe else { return Err(SharedSeedError::Recipe); };
    let d = own.len(); let b = next_power(d).ok_or(SharedSeedError::Size)?;
    let max_unary = b.checked_mul(8).and_then(|n| n.checked_add(1)).ok_or(SharedSeedError::Size)?;
    if primary[0]&1 == 0 || pool.len() > 4+log(b) as usize || pool.iter().any(|a| a[0]&1 == 0)
        || *selector_bits < b+1 || *selector_bits > max_unary || selector_words.len() != selector_bits.div_ceil(64)
        || (selector_bits%64 != 0 && selector_words.last().unwrap() >> (selector_bits%64) != 0) {
        return Err(SharedSeedError::Recipe);
    }
    let mut markers = Vec::with_capacity(b+1);
    for p in 0..*selector_bits { if (selector_words[p/64] >> (p%64))&1 != 0 { markers.push(p); } }
    if markers.len() != b+1 || markers[0] != 0 || markers[b] != selector_bits-1 { return Err(SharedSeedError::Recipe); }
    let selectors: Vec<usize> = markers.windows(2).map(|p| p[1]-p[0]-1).collect();
    let mut members = vec![Vec::new();b];
    for entry in own { members[shared_seed_hash(entry.key,*primary,log(b)).ok_or(SharedSeedError::Recipe)?].push(entry.key); }
    let q = members.iter().map(|m| (m.len() as u128)*(m.len() as u128)).sum::<u128>();
    if q > 6*(d as u128) { return Err(SharedSeedError::Recipe); }
    let mut capacities = Vec::with_capacity(b); let mut occupied = Vec::with_capacity(d);
    let mut offset = 0usize; let mut used = 0usize;
    for (i,group) in members.iter().enumerate() {
        let count = group.len();
        // Independently round the pair bound; do not trust a supplied geometry.
        let c = if count <= 1 { count } else {
            let target = 2u128*(count as u128)*(count as u128-1); let mut p = 1u128;
            while p < target { p *= 2; }
            usize::try_from(p).map_err(|_| SharedSeedError::Size)?
        };
        if c <= 1 && selectors[i] != 0 { return Err(SharedSeedError::Recipe); }
        let mut flags = vec![false;c];
        for &key in group {
            let local = if c == 1 { 0 } else {
                let a = *pool.get(selectors[i]).ok_or(SharedSeedError::Recipe)?;
                used = used.max(selectors[i]+1);
                shared_seed_hash(key,a,log(c)).ok_or(SharedSeedError::Recipe)?
            };
            if flags[local] { return Err(SharedSeedError::Recipe); }
            flags[local] = true; occupied.push(offset+local);
        }
        offset = offset.checked_add(c).ok_or(SharedSeedError::Size)?;
        capacities.push(c);
    }
    if used != pool.len() { return Err(SharedSeedError::Recipe); }
    let layout = Layout::new(context,d,*primary,pool.clone(),&capacities,&selectors,occupied,&mut work).ok_or(SharedSeedError::Recipe)?;
    Ok((SharedSeedDescriptor::Large(layout.root),work))
}

struct Evaluation { value: (Option<usize>,bool), bucket: usize, base: usize, capacity: usize, secondary: Option<SharedSeedCoefficient> }

fn checked_evaluation(context: Hash, root: SharedSeedRoot, key: Hash, proof: &SharedSeedEvaluationProof,
                      work: &mut SharedSeedHashWork) -> Option<Evaluation> {
    let b = geometry(root)?;
    let i = shared_seed_hash(key,root.primary,log(b))?;
    let first = bits::checked_marker(context,CAPACITY,root.capacity,i,&proof.capacity[0],work)?;
    let last = bits::checked_marker(context,CAPACITY,root.capacity,i+1,&proof.capacity[1],work)?;
    let base = first.checked_sub(i)?;
    let c = last.checked_sub(first)?.checked_sub(1)?;
    if base.checked_add(c)? > root.occupied.bit_len { return None; }
    if c == 0 {
        if proof.secondary.is_some() || proof.occupied.is_some() { return None; }
        return Some(Evaluation { value:(None,false),bucket:i,base,capacity:c,secondary:None });
    }
    let secondary = if c == 1 {
        if proof.secondary.is_some() { return None; } None
    } else {
        if !c.is_power_of_two() { return None; }
        let s = proof.secondary.as_ref()?;
        let first = bits::checked_marker(context,SELECTOR,root.selector,i,&s.markers[0],work)?;
        let last = bits::checked_marker(context,SELECTOR,root.selector,i+1,&s.markers[1],work)?;
        let j = last.checked_sub(first)?.checked_sub(1)?;
        if j >= root.pool_count || s.coefficient[0]&1 == 0 { return None; }
        let leaf = pool_leaf(context,root.pool_count,j,s.coefficient,work);
        if !bits::verify_path(context,POOL,root.pool_count,j,leaf,root.pool_root,&s.siblings,work) { return None; }
        Some(s.coefficient)
    };
    let slot = base.checked_add(match secondary { None => 0,Some(a) => shared_seed_hash(key,a,log(c))? })?;
    let occupied = proof.occupied.as_ref()?;
    if occupied.position != slot { return None; }
    let (one,_) = bits::checked_bit(context,OCCUPIED,root.occupied,occupied,work)?;
    Some(Evaluation { value:(Some(slot),one),bucket:i,base,capacity:c,secondary })
}

pub fn verify_shared_seed_evaluation(context: Hash, root: SharedSeedRoot, key: Hash, proof: &SharedSeedEvaluationProof)
    -> Option<((Option<usize>,bool),SharedSeedHashWork)>
{
    let mut work = SharedSeedHashWork::default();
    let value = checked_evaluation(context,root,key,proof,&mut work)?.value;
    Some((value,work))
}

/// Only checks the two keys' function relation. Authentication and interval
/// membership of owner_key must be checked by the enclosing log verifier.
pub fn verify_shared_seed_collision(context: Hash, root: SharedSeedRoot, key: Hash, owner_key: Hash,
                                     proof: &SharedSeedEvaluationProof) -> bool {
    let mut work = SharedSeedHashWork::default();
    let Some(e) = checked_evaluation(context,root,key,proof,&mut work) else { return false; };
    if key == owner_key || !e.value.1 { return false; }
    let Some(b) = geometry(root) else { return false; };
    if shared_seed_hash(owner_key,root.primary,log(b)) != Some(e.bucket) { return false; }
    let local = if e.capacity == 1 { Some(0) } else { e.secondary.and_then(|a| shared_seed_hash(owner_key,a,log(e.capacity))) };
    local.and_then(|v| e.base.checked_add(v)) == e.value.0
}

#[cfg(test)]
#[path = "shared_seed_tests.rs"]
mod tests;
