#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeometryError {
    InvalidInterval,
    InvalidRange,
    InvalidBaseHeight,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Interval {
    start: usize,
    height: u32,
}

impl Interval {
    pub fn new(start: usize, height: u32) -> Result<Self, GeometryError> {
        let size = 1usize.checked_shl(height).ok_or(GeometryError::InvalidInterval)?;
        if start % size != 0 || start.checked_add(size).is_none() {
            return Err(GeometryError::InvalidInterval);
        }
        Ok(Self { start, height })
    }

    pub fn start(self) -> usize { self.start }
    pub fn height(self) -> u32 { self.height }
    pub fn size(self) -> usize { 1usize << self.height }
    pub fn end(self) -> usize { self.start + self.size() }
    pub fn index(self) -> usize { self.start >> self.height }
    pub fn contains(self, other: Self) -> bool { self.start <= other.start && other.end() <= self.end() }

    pub fn children(self) -> Option<[Self; 2]> {
        let height = self.height.checked_sub(1)?;
        Some([Self { start: self.start, height }, Self { start: self.start + (1usize << height), height }])
    }

    pub fn parent(self) -> Option<Self> {
        let height = self.height + 1;
        let size = 1usize.checked_shl(height)?;
        Self::new(self.start / size * size, height).ok()
    }

    /// None means the deadline is beyond the representable source-count range.
    pub fn ready_at(self, base_height: u32) -> Option<usize> {
        if self.height <= base_height { Some(self.end()) }
        else { self.end().checked_add(self.size() >> base_height) }
    }

    pub fn ready(self, count: usize, base_height: u32) -> bool {
        self.ready_at(base_height).is_some_and(|deadline| deadline <= count)
    }
}

fn validate_base(base_height: u32) -> Result<(), GeometryError> {
    if base_height >= usize::BITS { Err(GeometryError::InvalidBaseHeight) } else { Ok(()) }
}

pub fn canonical_range(mut start: usize, end: usize) -> Result<Vec<Interval>, GeometryError> {
    if start > end { return Err(GeometryError::InvalidRange); }
    let mut result = Vec::new();
    while start < end {
        let available = (end - start).ilog2();
        let height = if start == 0 { available } else { available.min(start.trailing_zeros()) };
        let interval = Interval::new(start, height)?;
        start = interval.end();
        result.push(interval);
    }
    Ok(result)
}

pub fn ready_range(start: usize, end: usize, count: usize, base_height: u32)
    -> Result<Vec<Interval>, GeometryError> {
    validate_base(base_height)?;
    if end > count { return Err(GeometryError::InvalidRange); }
    let mut stack = canonical_range(start, end)?;
    stack.reverse();
    let mut result = Vec::new();
    while let Some(interval) = stack.pop() {
        if interval.ready(count, base_height) { result.push(interval); }
        else {
            let [left, right] = interval.children().expect("completed singletons are always ready");
            stack.push(right);
            stack.push(left);
        }
    }
    Ok(result)
}

pub fn ready_cover(count: usize, base_height: u32) -> Result<Vec<Interval>, GeometryError> {
    ready_range(0, count, count, base_height)
}

pub fn pending_prefix(count: usize, base_height: u32) -> Result<Vec<Interval>, GeometryError> {
    validate_base(base_height)?;
    let mut result = Vec::new();
    if count == 0 { return Ok(result); }
    for height in base_height + 1..=count.ilog2() {
        let size = 1usize << height;
        let end = count / size * size;
        let interval = Interval::new(end - size, height)?;
        if !interval.ready(count, base_height) { result.push(interval); }
    }
    Ok(result)
}

pub(crate) fn ready_parent(left: Interval, right: Interval, count: usize, base_height: u32) -> Option<Interval> {
    if left.height != right.height || left.end() != right.start { return None; }
    let parent = left.parent()?;
    (parent.start == left.start && parent.ready(count, base_height)).then_some(parent)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtensionPlan {
    pub old: Vec<Interval>,
    pub suffix: Vec<Interval>,
    pub merges: Vec<Interval>,
    pub new: Vec<Interval>,
}

pub fn extension_plan(old_count: usize, new_count: usize, base_height: u32)
    -> Result<ExtensionPlan, GeometryError> {
    if old_count > new_count { return Err(GeometryError::InvalidRange); }
    let old = ready_cover(old_count, base_height)?;
    let suffix = ready_range(old_count, new_count, new_count, base_height)?;
    let mut stack = Vec::new();
    let mut merges = Vec::new();
    for interval in old.iter().chain(&suffix).copied() {
        stack.push(interval);
        while stack.len() >= 2 {
            let len = stack.len();
            let Some(parent) = ready_parent(stack[len - 2], stack[len - 1], new_count, base_height) else { break; };
            stack.truncate(len - 2);
            stack.push(parent);
            merges.push(parent);
        }
    }
    Ok(ExtensionPlan { old, suffix, merges, new: stack })
}
