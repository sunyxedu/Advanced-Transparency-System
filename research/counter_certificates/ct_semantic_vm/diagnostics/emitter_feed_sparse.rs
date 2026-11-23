use super::*;
use std::collections::BTreeMap;

risc0_zkvm::guest::entry!(main);

fn push(peaks: &mut Vec<Digest>, start: usize, width: usize, x: Digest) {
    assert!(width.is_power_of_two() && start % width == 0);
    append(peaks, start / width, x, join);
}

fn complement(
    rd: &mut impl Read, base: usize, mut at: usize, end: usize,
    tape: &mut Vec<u8>, peaks: &mut Vec<Digest>,
) {
    while at < end {
        let max_bits = (end - at).ilog2();
        let width = 1usize << max_bits.min(at.trailing_zeros());
        let mut bytes = [0u8; 32];
        rd.read_exact(&mut bytes).unwrap();
        let h = Digest::try_from(bytes.as_slice()).unwrap();
        tape.extend(((at - base) as u32).to_be_bytes());
        tape.extend((width as u32).to_be_bytes());
        tape.extend(bytes);
        push(peaks, at, width, h);
        at += width;
    }
}

fn main() {
    let mut rd = BufReader::with_capacity(8192, env::stdin());
    let mut tag = [0; 8];
    rd.read_exact(&mut tag).unwrap();
    assert_eq!(&tag, b"SPinput1");
    let epochs = word(&mut rd);
    assert!(epochs > 0);
    let mut base = 0usize;
    let mut raw = Vec::new();
    let mut cuts = Vec::new();
    for e in 0..epochs {
        let size = word(&mut rd) as usize;
        let count = word(&mut rd) as usize;
        assert!((1..=1<<20).contains(&size) && count <= size);
        let end = base.checked_add(size).unwrap();
        let mut at = base;
        let mut offsets = Vec::with_capacity(count);
        let mut context = b"SPcover1".to_vec();
        context.extend((count as u32).to_be_bytes());
        for _ in 0..count {
            let p = word(&mut rd) as usize;
            assert!(p < size && offsets.last().is_none_or(|old| *old < p));
            context.extend((p as u32).to_be_bytes());
            offsets.push(p);
        }
        let mut hmap = BTreeMap::new();
        let mut selected = b"SFleav01".to_vec();
        selected.extend([0; 4]);
        let mut keep = 0u32;
        let mut page = page_start();
        let (mut parts, mut in_page, mut pages) = (Vec::new(), 0, 0);
        for offset in offsets {
            let p = base + offset;
            complement(&mut rd, base, at, p, &mut context, &mut raw);
            let n = word(&mut rd) as usize;
            let d = word(&mut rd) as usize;
            let mut flag = [0];
            rd.read_exact(&mut flag).unwrap();
            assert!(n <= 4*1024*1024-12 && d > 0 && d <= 12*n+8200 && flag[0] < 2);
            let mut shape = vec![0; d];
            let mut body = vec![0; n+1];
            rd.read_exact(&mut shape).unwrap();
            rd.read_exact(&mut body[1..]).unwrap();
            let h = hash(&body);
            let shown = visible(&body[1..], &shape);
            push(&mut raw, p, 1, h);
            hmap.insert(offset, h);
            if flag[0] != 0 {
                keep += 1;
                selected.extend((offset as u32).to_be_bytes());
                selected.extend(h.as_bytes());
            }
            if in_page == 256 || page.len()+8+d+shown.len() > 64*1024*1024 {
                close_page(&mut page,&mut in_page,&mut parts,&mut pages);
            }
            page.extend((n as u32).to_be_bytes());page.extend((d as u32).to_be_bytes());
            page.extend(shape);page.extend(shown);
            assert!(page.len() <= 64*1024*1024);
            in_page += 1;at = p+1;
        }
        complement(&mut rd, base, at, end, &mut context, &mut raw);
        close_page(&mut page,&mut in_page,&mut parts,&mut pages);
        let obs_root = if parts.is_empty() { hash(&[]) } else { root(&parts,join) };
        let mut obs = b"SPobs001".to_vec();
        obs.extend(obs_root.as_bytes());obs.extend(hash(&context).as_bytes());
        selected[8..12].copy_from_slice(&keep.to_be_bytes());
        let groups = word(&mut rd);
        let mut group = b"SFgrps01".to_vec();
        group.extend(groups.to_be_bytes());
        let mut previous = None;
        for _ in 0..groups {
            let mut key = [0;32];
            rd.read_exact(&mut key).unwrap();
            assert!(previous.is_none_or(|old|old<key));previous=Some(key);
            let len = word(&mut rd) as usize;
            assert!(len > 0 && len <= count);
            group.extend(key);group.extend((len as u32).to_be_bytes());
            let mut nodes = Vec::new();let mut last=None;
            for j in 0..len{
                let p = word(&mut rd) as usize;
                assert!(last.is_none_or(|old|old<p));last=Some(p);
                group.extend((p as u32).to_be_bytes());
                append(&mut nodes,j,posting((base+p) as u64,*hmap.get(&p).unwrap()),fork);
            }
            group.extend(root(&nodes,fork).h.as_bytes());
        }
        let mut frame = b"\0SFframe1".to_vec();
        frame.extend((e+1).to_be_bytes());frame.extend((base as u64).to_be_bytes());
        frame.extend((end as u64).to_be_bytes());frame.extend(root(&raw,join).as_bytes());
        frame.extend(hash(&obs).as_bytes());frame.extend(hash(&selected).as_bytes());frame.extend(hash(&group).as_bytes());
        append(&mut cuts,e as usize,hash(&frame),join);base=end;
    }
    assert_eq!(rd.read(&mut [0;1]).unwrap(),0);
    env::commit_slice(b"SPclaim1");env::commit_slice(&epochs.to_be_bytes());
    env::commit_slice(&(base as u64).to_be_bytes());env::commit_slice(root(&raw,join).as_bytes());
    env::commit_slice(root(&cuts,join).as_bytes());
}
