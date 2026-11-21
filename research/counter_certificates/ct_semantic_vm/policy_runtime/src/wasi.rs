//! The deterministic Preview 1 environment admitted by this program.
use wasmi::{Caller, Error, Linker, Memory, StoreLimits, StoreLimitsBuilder};

const NS: &str = "wasi_snapshot_preview1";
const FAULT: i32 = 21;
const BADF: i32 = 8;
const INVAL: i32 = 28;

pub struct Host {
    fds: u8,
    pub limits: StoreLimits,
}

impl Host {
    pub fn new() -> Self {
        Self { fds: 7, limits: StoreLimitsBuilder::new().memory_size(64*1024*1024).build() }
    }
    fn open(&self, fd: u32) -> bool { fd < 3 && self.fds & (1 << fd) != 0 }
}

fn memory(c: &Caller<'_, Host>) -> Option<Memory> { c.get_export("memory")?.into_memory() }

fn span(c: &Caller<'_, Host>, addr: i32, size: usize) -> Option<std::ops::Range<usize>> {
    let start = addr as u32 as usize;
    let end = start.checked_add(size)?;
    (end <= memory(c)?.data(c).len()).then_some(start..end)
}

fn put(c: &mut Caller<'_, Host>, addr: i32, value: &[u8]) -> i32 {
    if let (Some(range), Some(mem)) = (span(c,addr,value.len()), memory(c)) {
        mem.data_mut(c)[range].copy_from_slice(value);
        0
    } else { FAULT }
}

fn sizes(mut c: Caller<'_, Host>, count: i32, bytes: i32) -> i32 {
    if span(&c,count,4).is_none() || span(&c,bytes,4).is_none() { return FAULT; }
    put(&mut c,count,&[0;4]);
    put(&mut c,bytes,&[0;4])
}

fn strings(c: Caller<'_, Host>, a: i32, b: i32) -> i32 {
    if span(&c,a,0).is_some() && span(&c,b,0).is_some() { 0 } else { FAULT }
}

fn fd_write(mut c: Caller<'_, Host>, fd: i32, vec: i32, count: i32, out: i32) -> Result<i32,Error> {
    if !c.data().open(fd as u32) { return Ok(BADF); }
    let bytes = (count as u32 as usize).checked_mul(8).ok_or_else(||Error::new("invalid iovec count"))?;
    if fd == 0 { return Err(Error::new("write to input descriptor")); }
    let Some(range) = span(&c,vec,bytes) else { return Ok(FAULT) };
    let mem = memory(&c).unwrap().data(&c);
    let mut total = 0u32;
    for pair in mem[range].chunks_exact(8) {
        let addr = u32::from_le_bytes(pair[..4].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(pair[4..].try_into().unwrap());
        if addr.checked_add(len as usize).is_none_or(|end| end > mem.len()) { return Ok(FAULT); }
        total = total.wrapping_add(len);
    }
    Ok(put(&mut c,out,&total.to_le_bytes()))
}

pub fn link(linker: &mut Linker<Host>) -> Result<(),Error> {
    linker.func_wrap(NS,"args_sizes_get",sizes)?;
    linker.func_wrap(NS,"environ_sizes_get",sizes)?;
    linker.func_wrap(NS,"args_get",strings)?;
    linker.func_wrap(NS,"environ_get",strings)?;
    linker.func_wrap(NS,"sched_yield",|| -> i32 { 0 })?;
    linker.func_wrap(NS,"clock_time_get",|mut c: Caller<'_,Host>, id: i32, _: i64, out: i32| {
        let ns: u64 = match id { 0 => 1_000_000_000, 1 => 1_000_000, _ => return INVAL };
        put(&mut c,out,&ns.to_le_bytes())
    })?;
    linker.func_wrap(NS,"random_get",|mut c: Caller<'_,Host>, addr: i32, size: i32| {
        let Some(range) = span(&c,addr,size as u32 as usize) else { return FAULT };
        memory(&c).unwrap().data_mut(&mut c)[range].fill(0);
        0
    })?;
    linker.func_wrap(NS,"fd_close",|mut c: Caller<'_,Host>, fd: i32| {
        if !c.data().open(fd as u32) { return BADF; }
        c.data_mut().fds &= !(1 << fd);
        0
    })?;
    linker.func_wrap(NS,"fd_fdstat_get",|mut c: Caller<'_,Host>, fd: i32, out: i32| {
        if span(&c,out,24).is_none() { return FAULT; }
        if !c.data().open(fd as u32) { return BADF; }
        let mut state = [0;24];
        state[0] = 1;
        state[8..12].copy_from_slice(&[255,1,224,8]);
        put(&mut c,out,&state)
    })?;
    linker.func_wrap(NS,"fd_fdstat_set_flags",|c: Caller<'_,Host>, fd: i32, flags: i32| {
        if flags & 26 != 0 { return INVAL; }
        if !c.data().open(fd as u32) { return BADF; }
        if flags & 4 != 0 { 52 } else { 0 }
    })?;
    linker.func_wrap(NS,"fd_prestat_get",|mut c: Caller<'_,Host>, fd: i32, out: i32| {
        if !c.data().open(fd as u32) { return BADF; }
        put(&mut c,out,&[0;8])
    })?;
    linker.func_wrap(NS,"fd_prestat_dir_name",|c: Caller<'_,Host>, fd: i32, out: i32, len: i32| {
        if !c.data().open(fd as u32) { return BADF; }
        if len != 0 { return 37; }
        if span(&c,out,0).is_some() { 0 } else { FAULT }
    })?;
    linker.func_wrap(NS,"fd_write",fd_write)?;
    linker.func_wrap(NS,"proc_exit",|_: i32| -> Result<(),Error> { Err(Error::new("policy exited")) })?;
    linker.func_wrap(NS,"poll_oneoff",|_: i32, _: i32, _: i32, _: i32| -> Result<i32,Error> {
        Err(Error::new("polling outside this deterministic host profile"))
    })?;
    Ok(())
}
