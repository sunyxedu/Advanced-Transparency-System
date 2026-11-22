//! A native opening of user mode and the two inaccessible supervisor-dispatch pages.
use super::*;
use risc0_circuit_rv32im::execute::{ECALL_DISPATCH_ADDR, MEMORY_PAGES, SUSPEND_MODE_ADDR, SUSPEND_PC_ADDR,
                                    TRAP_DISPATCH_ADDR, USER_END_ADDR, USER_START_ADDR};
use std::collections::BTreeMap;

pub const REG: u32 = USER_REGS_ADDR.0 / PAGE_BYTES as u32;
pub const ECALL: u32 = ECALL_DISPATCH_ADDR.0 / PAGE_BYTES as u32;
pub const TRAP: u32 = TRAP_DISPATCH_ADDR.0 / PAGE_BYTES as u32;
const _: () = assert!(REG < ECALL && ECALL < TRAP);
// All ten Exception values in the locked ISA read words within the same page.
const _: () = assert!((TRAP_DISPATCH_ADDR.0 + 9*4)/PAGE_BYTES as u32 == TRAP);

fn empty(levels:&[Digest], node:u32) -> Digest {
    levels[(MEMORY_PAGES.ilog2()-node.ilog2()) as usize]
}

pub fn user(registers:&Page) -> Result<u32> {
    let mode=registers.load(SUSPEND_MODE_ADDR.waddr());
    let pc=registers.load(SUSPEND_PC_ADDR.waddr());
    ensure!(mode==0 && pc>=USER_START_ADDR.0 && pc<USER_END_ADDR.0 && pc%4==0, "expected genuine user-mode resumption");
    Ok(pc)
}

pub fn closed(leaves:&[(u32,Digest)], siblings:&[Digest]) -> Result<Digest> {
    ensure!(!leaves.is_empty() && leaves.last().unwrap().0<MEMORY_PAGES as u32
        && leaves.windows(2).all(|p|p[0].0<p[1].0) && leaves.iter().all(|p|pages::canonical(&p.1))
        && siblings.iter().all(pages::canonical), "invalid native opening");
    let mut supplied=siblings.iter();
    let mut stack=Vec::new();
    for op in pages::schedule(leaves)? {
        let v=match op {
            pages::Position::Open(i) => leaves[i].1,
            pages::Position::Opaque(_) => *supplied.next().context("missing native guard sibling")?,
            pages::Position::Join => {
                let right=stack.pop().unwrap();
                pages::pair(stack.pop().unwrap(),right)
            }
        };
        stack.push(v);
    }
    ensure!(supplied.next().is_none() && stack.len()==1, "extra native guard sibling");
    Ok(stack[0])
}

#[derive(Serialize,Deserialize)]
pub struct Guard {
    registers: Page,
    siblings: Vec<(u8,Digest)>,
}

pub fn verify(pre:Digest, guard:&Guard) -> Result<serde_json::Value> {
    let pc=user(&guard.registers)?;
    let levels=mask::poison_levels();
    let keys=[(REG,guard.registers.digest()),(ECALL,levels[0]),(TRAP,levels[0])];
    let mut supplied=guard.siblings.iter().peekable();
    let mut siblings=Vec::new();
    for op in pages::schedule(&keys)? {
        if let pages::Position::Opaque(i)=op {
            let ordinal=u8::try_from(siblings.len())?;
            let implicit=empty(&levels,i);
            let h=if supplied.peek().is_some_and(|(k,_)|*k==ordinal) {
                let &(_,v)=supplied.next().unwrap();
                ensure!(v!=implicit, "explicit poison guard sibling");
                v
            } else { implicit };
            siblings.push(h);
        }
    }
    ensure!(supplied.next().is_none() && closed(&keys,&siblings)?==pre, "guard does not open the masked start");
    Ok(json!({"user_pc":pc,"resume_mode":0,"dispatch_pages":[ECALL,TRAP],
              "explicit_siblings":guard.siblings.len(),"guard_bytes":bincode::serialized_size(guard)?}))
}

pub fn make(wire:&Wire) -> Result<(Digest,Guard)> {
    ensure!(wire.tag==*b"RVscop01" && !wire.pages.is_empty() && wire.pages.last().unwrap().0<MEMORY_PAGES as u32
            && wire.pages.windows(2).all(|p|p[0].0<p[1].0)
            && [ECALL,TRAP].iter().all(|idx|wire.pages.binary_search_by_key(idx,|p|p.0).is_err()),
            "scope includes a dispatcher or is malformed");
    let i=wire.pages.binary_search_by_key(&REG,|p|p.0).ok().context("missing entering register page")?;
    let registers=wire.pages[i].1.clone();
    user(&registers)?;
    let mut nodes=BTreeMap::new();
    let mut stack=Vec::<(u32,Digest)>::new();
    let levels=mask::poison_levels();
    for op in pages::schedule(&wire.pages)? {
        let (id,h)=match op {
            pages::Position::Open(i)=>(MEMORY_PAGES as u32 + wire.pages[i].0,wire.pages[i].1.digest()),
            pages::Position::Opaque(node)=>(node,empty(&levels,node)),
            pages::Position::Join=>{
                let (right,b)=stack.pop().unwrap();
                let (_,a)=stack.pop().unwrap();
                (right/2,pages::pair(a,b))
            }
        };
        nodes.insert(id,h);
        stack.push((id,h));
    }
    let pre=stack[0].1;
    let mut ordinal=0u8;
    let mut siblings=Vec::new();
    for op in pages::schedule(&[(REG,()),(ECALL,()),(TRAP,())])? {
        if let pages::Position::Opaque(node)=op {
            let implicit=empty(&levels,node);
            if let Some(&value)=nodes.get(&node).filter(|&&d|d!=implicit) { siblings.push((ordinal,value)); }
            ordinal+=1;
        }
    }
    let guard=Guard {registers,siblings};
    verify(pre,&guard)?;
    Ok((pre,guard))
}
