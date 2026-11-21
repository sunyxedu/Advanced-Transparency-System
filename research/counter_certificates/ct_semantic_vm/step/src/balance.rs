use super::{bind, index, local_groups, read, word, Frontier, Hash, MAPPER};
use std::io::Read;

mod belt;
mod compact;
mod merkle;
mod joint_binary;
pub mod birth_batch;
mod packet;
mod replay;
mod swept;
use belt::{LIMIT, PAYLOAD, RAW};

mod profiles { include!("../../directory_profile.rs"); }

type Vector = [u8; 128];

fn wrapped_digest(hash: Hash) -> Vector {
    let mut out = [0; 128];
    out[..32].copy_from_slice(&hash);
    out[32] = u8::from(hash == [0; 32]);
    out
}

fn token_domain(domain: &[u8], bits: u8, level: usize, slot: u32, body: &[u8]) -> Vector {
    let mut input = Vec::with_capacity(17 + domain.len() + body.len());
    input.extend_from_slice(b"BRATOM01");
    input.extend_from_slice(domain);
    input.extend_from_slice(&256u16.to_be_bytes());
    input.push(bits);
    input.extend_from_slice(&(level as u16).to_be_bytes());
    input.extend_from_slice(&slot.to_be_bytes());
    input.extend_from_slice(body);
    let mut expansion = [0; 41];
    expansion[..8].copy_from_slice(b"BREXPD01");
    expansion[8..40].copy_from_slice(&index::hash(&input));
    let mut out = [0; 128];
    for (i, chunk) in out.chunks_exact_mut(32).enumerate() {
        expansion[40] = i as u8;
        chunk.copy_from_slice(&index::hash(&expansion));
    }
    out
}

fn token(bits: u8, level: usize, slot: u32, body: &[u8]) -> Vector {
    token_domain(&[], bits, level, slot, body)
}

fn change(before: &Vector, old_token: Vector, new_token: Vector) -> Vector {
    let mut out = [0; 128];
    for i in (0..128).step_by(8) {
        let read_limb = |v: &Vector| u64::from_le_bytes(v[i..i + 8].try_into().unwrap());
        let next = read_limb(before)
            .wrapping_sub(read_limb(&old_token))
            .wrapping_add(read_limb(&new_token));
        out[i..i + 8].copy_from_slice(&next.to_le_bytes());
    }
    out
}

fn digit(key: &Hash, bits: u8, level: usize, depth: usize) -> u32 {
    let offset = (depth - 1 - level) * usize::from(bits);
    let byte = 31 - offset / 8;
    let upper = if byte == 0 {
        0
    } else {
        u16::from(key[byte - 1]) << 8
    };
    let pair = upper | u16::from(key[byte]);
    u32::from((pair >> (offset % 8)) & ((1u16 << bits) - 1))
}

#[derive(Clone, Copy)]
struct Head {
    last: u64,
    count: u32,
    posting: Hash,
}

impl Head {
    fn read_body(input: &mut impl Read) -> Self {
        let last = u64::from_be_bytes(read(input));
        let count: u32 = u64::from_be_bytes(read(input)).try_into().unwrap();
        assert!(count > 0 && u64::from(count) <= last);
        Self {
            last,
            count,
            posting: read(input),
        }
    }

    fn read(input: &mut impl Read) -> Option<Self> {
        match read::<1>(input)[0] {
            0 => None,
            1 => Some(Self::read_body(input)),
            _ => panic!("invalid head tag"),
        }
    }

    fn encode(self) -> [u8; 49] {
        let mut body = [0; 49];
        body[0] = 1;
        body[1..9].copy_from_slice(&self.last.to_be_bytes());
        body[9..17].copy_from_slice(&u64::from(self.count).to_be_bytes());
        body[17..].copy_from_slice(&self.posting);
        body
    }
}

fn route(label: &[u8]) -> Hash {
    let mut key_bytes = b"BRROUT01".to_vec();
    key_bytes.extend_from_slice(label);
    index::hash(&key_bytes)
}

fn posting_update(
    input: &mut impl Read,
    old: Option<Head>,
    base: u32,
    raw: &[Hash],
    positions: &[usize],
) -> Head {
    let first = u64::from(base) + positions[0] as u64 + 1;
    assert!(old.is_none_or(|head| head.last < first));
    let mut head = old.unwrap_or_else(|| Head {
        last: 0,
        count: 0,
        posting: PAYLOAD.empty(),
    });
    for &local in positions {
        let p = u64::from(base) + local as u64;
        head.posting = PAYLOAD.append(input, head.count, head.posting, bind(p, raw[local]));
        head.count += 1;
        head.last = p + 1;
    }
    head
}

fn segment_marker(base:u32,raw:&[Hash],positions:&[usize]) -> (u64,Hash) {
    let last=u64::from(base)+*positions.last().unwrap() as u64;
    if positions.len()==1 {return (2*last,raw[positions[0]]);}
    let mut tree=Frontier::default();
    for &i in positions {tree.append(bind(u64::from(base)+i as u64,raw[i]));}
    let mut data=[0u8;48];
    data[..8].copy_from_slice(b"PDSEG001");
    data[8..16].copy_from_slice(&(positions.len() as u64).to_be_bytes());
    data[16..].copy_from_slice(&tree.root());
    (2*last+1,index::hash(&data))
}

fn posting_group(input:&mut impl Read,old:Option<Head>,base:u32,raw:&[Hash],positions:&[usize],segmented:bool) -> Head {
    if !segmented {return posting_update(input,old,base,raw,positions);}
    let (pos,value)=segment_marker(base,raw,positions);
    let prior=old.unwrap_or_else(||Head{last:0,count:0,posting:PAYLOAD.empty()});
    assert!(prior.last<=pos);
    Head{last:pos+1,count:prior.count+1,posting:PAYLOAD.append(input,prior.count,prior.posting,bind(pos,value))}
}

fn write_group(
    input: &mut impl Read,
    root: Vector,
    bits: u8,
    base: u32,
    raw: &[Hash],
    group: &super::Group,
) -> Vector {
    let depth = 256usize.div_ceil(usize::from(bits));
    let key = route(&group.key);
    let old = Head::read(input);
    let entries = word(input);
    assert!(entries < depth);
    let mut prior = vec![[0; 128]; depth];
    prior[0] = root;
    let mut previous = None;
    for _ in 0..entries {
        let level = usize::from(u16::from_be_bytes(read(input)));
        assert!(level + 1 < depth && previous.is_none_or(|p| p < level));
        prior[level + 1] = read(input);
        assert_ne!(prior[level + 1], [0; 128]);
        previous = Some(level);
    }
    let head = posting_update(input, old, base, raw, &group.positions);
    let level = depth - 1;
    let slot = digit(&key, bits, level, depth);
    let old_body = old.map(Head::encode);
    let old_token = token(
        bits,
        level,
        slot,
        old_body.as_ref().map_or(&[0][..], |h| h.as_slice()),
    );
    let mut state = change(
        &prior[level],
        old_token,
        token(bits, level, slot, &head.encode()),
    );
    for i in (0..level).rev() {
        let j = digit(&key, bits, i, depth);
        state = change(
            &prior[i],
            token(bits, i, j, &prior[i + 1]),
            token(bits, i, j, &state),
        );
    }
    state
}

pub fn transition(mut input: impl Read, verify_source: impl FnOnce(&[u8; 144])) -> Vec<u8> {
    assert_eq!(&read::<8>(&mut input), b"BRWIT001");
    let profile = read::<1>(&mut input)[0];
    assert!(profiles::supported(profile));
    let packets=profiles::is_packet(profile);
    let bits=if packets {profile & 15} else if (0x21..=0x24).contains(&profile) {1} else {profile & 0x3f};
    let before = read::<168>(&mut input);
    let base: u32 = u64::from_be_bytes(before[..8].try_into().unwrap())
        .try_into()
        .unwrap();
    let mut raw_root: Hash = before[8..40].try_into().unwrap();
    let mut root: Vector = before[40..].try_into().unwrap();
    if base == 0 {
        assert_eq!(raw_root, RAW.empty());
        assert_eq!(root, [0; 128]);
    }
    let source = read::<144>(&mut input);
    assert_eq!(&source[..8], b"CTVX0001");
    assert_eq!(source[8..40], MAPPER);
    let n: u32 = u64::from_be_bytes(source[40..48].try_into().unwrap())
        .try_into()
        .unwrap();
    assert!(n > 0 && n <= 1 << 20);
    let end = base.checked_add(n).unwrap();
    assert!(end <= LIMIT);
    verify_source(&source);
    let mut block = Frontier::default();
    let raw: Vec<Hash> = (0..n).map(|_| read(&mut input)).collect();
    for &leaf in &raw {
        block.append(leaf);
    }
    assert_eq!(block.root(), source[48..80]);
    for (i, &leaf) in raw.iter().enumerate() {
        raw_root = RAW.append(&mut input, base + i as u32, raw_root, leaf);
    }
    let groups = local_groups(&mut input, raw.len(), source[80..112].try_into().unwrap());
    if packets {
        root = packet::write_batch(&mut input,root,profile,base,&raw,&groups);
    } else if profile == 0x22 || profile == 0x24 {
        root = joint_binary::write_batch(&mut input,root,base,&raw,&groups,profile==0x24);
    } else if profile == 0x21 || profile==0x23 {
        root = merkle::write_batch(&mut input, root, base, &raw, &groups,profile==0x23);
    } else if profile & 0xc0 == 0xc0 {
        root = replay::write_batch(&mut input, root, bits, base, &raw, &groups);
    } else if profile & 0x40 != 0 {
        root = swept::write_batch(&mut input, root, bits, base, &raw, &groups);
    } else {
        for group in &groups {
            root = if profile & 0x80 != 0 {
                compact::write_group(&mut input, root, bits, base, &raw, group)
            } else {
                write_group(&mut input, root, bits, base, &raw, group)
            };
        }
    }
    assert_eq!(input.read(&mut [0u8; 1]).unwrap(), 0);
    let mut journal = b"BRSTEP01".to_vec();
    journal.extend_from_slice(&MAPPER);
    journal.push(profile);
    journal.extend_from_slice(&before);
    journal.extend_from_slice(&u64::from(end).to_be_bytes());
    journal.extend_from_slice(&raw_root);
    journal.extend_from_slice(&root);
    journal
}

pub mod checkpoint;
