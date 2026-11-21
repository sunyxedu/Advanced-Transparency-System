//! Deterministic I/O for the pinned raw and directory executables. The guest computes its journal digest.
use anyhow::{bail, ensure, Context, Result};
use risc0_binfmt::ProgramBinary;
use risc0_circuit_rv32im::execute::{Syscall, SyscallContext};
use risc0_zkvm::sha::Digest;
use risc0_zkvm_platform::syscall::{
    nr::{SYS_GETENV, SYS_RANDOM, SYS_READ, SYS_WRITE},
    reg_abi::{REG_A3, REG_A4},
};
use serde::{Deserialize, Serialize};
use std::{cell::Cell, collections::BTreeMap};

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub root: Digest,
    pub image_id: Digest,
    pub sites: BTreeMap<u32, usize>,
}

impl Profile {
    pub fn from_binary(binary: &ProgramBinary) -> Result<Self> {
        let names = [SYS_READ.as_str(), SYS_WRITE.as_str(), SYS_RANDOM.as_str(), SYS_GETENV.as_str()];
        let sites = super::pages::call_sites(binary.user_elf, binary.kernel_elf, &names)?;
        ensure!((0..3).all(|op| sites.values().any(|&x| x == op)), "incomplete pinned I/O ABI");
        let mut image = binary.to_image()?;
        let root = image.image_id();
        let image_id = risc0_zkvm::sha::Digestible::digest(&risc0_zkvm::SystemState { pc: 0, merkle_root: root });
        Ok(Self { root, image_id, sites })
    }
}

#[derive(Copy, Clone, Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct PortState {
    pub offset: u64,
    pub a0: u32,
    pub a1: u32,
}

pub struct Ports<'a> {
    profile: &'a Profile,
    data: &'a [u8],
    start: u64,
    total: u64,
    state: Cell<PortState>,
}

impl<'a> Ports<'a> {
    pub fn new(profile: &'a Profile, data: &'a [u8], total: u64, before: PortState) -> Result<Self> {
        ensure!(before.offset <= total && data.len() as u64 <= total-before.offset, "invalid private input extent");
        Ok(Self { profile, data, start: before.offset, total, state: Cell::new(before) })
    }

    pub fn state(&self) -> PortState { self.state.get() }

    fn stdin(&self, ctx: &mut impl SyscallContext, buf: &mut [u8]) -> Result<PortState> {
        ensure!(ctx.peek_register(REG_A3)? == 0 && buf.len().is_multiple_of(4), "invalid stdin request");
        let requested = ctx.peek_register(REG_A4)? as usize;
        ensure!(requested >= buf.len(), "invalid aligned read width");
        let old = self.state();
        let remaining = usize::try_from(self.total-old.offset)?;
        let main = buf.len().min(remaining);
        let tail = if requested-main <= 4 { (requested-main).min(remaining-main) } else { 0 };
        let offset = usize::try_from(old.offset-self.start)?;
        let n = main+tail;
        let data = self.data.get(offset..offset.checked_add(n).context("input overflow")?)
            .context("missing private bytes for this segment")?;
        buf.fill(0);
        buf[..main].copy_from_slice(&data[..main]);
        let mut last = [0; 4];
        last[..tail].copy_from_slice(&data[main..]);
        Ok(PortState { offset: old.offset+n as u64, a0: n.try_into()?, a1: u32::from_le_bytes(last) })
    }
}

impl Syscall for Ports<'_> {
    fn host_read(&self, ctx: &mut impl SyscallContext, fd: u32, buf: &mut [u8]) -> Result<u32> {
        let old = self.state();
        if fd == 0 {
            ensure!(buf.len() == 8, "incorrect return-register width");
            buf[..4].copy_from_slice(&old.a0.to_le_bytes());
            buf[4..].copy_from_slice(&old.a1.to_le_bytes());
            return Ok(8);
        }
        let state = match self.profile.sites.get(&fd).context("unregistered host-call site")? {
            0 => self.stdin(ctx, buf)?,
            1 => {
                ensure!(buf.is_empty() && (1..=3).contains(&ctx.peek_register(REG_A3)?), "invalid guest output request");
                PortState { offset: old.offset, a0: 0, a1: 0 }
            }
            2 => {
                // Public deterministic machine initialization, including after a pause.
                buf.fill(0);
                PortState { offset: old.offset, a0: buf.len().try_into()?, a1: 0 }
            }
            3 => {
                buf.fill(0);
                PortState { offset: old.offset, a0: u32::MAX, a1: 0 }
            }
            _ => bail!("unsupported host-call type"),
        };
        self.state.set(state);
        Ok(buf.len().try_into()?)
    }

    fn host_write(&self, _: &mut impl SyscallContext, _: u32, buf: &[u8]) -> Result<u32> {
        // This ISA channel sends diagnostics to the host; it returns exactly the number of bytes.
        Ok(buf.len().try_into()?)
    }
}
