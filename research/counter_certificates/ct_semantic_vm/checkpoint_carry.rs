pub fn add(chain:[u8;32],manifest:&[u8;124],hash:impl FnOnce(&[u8])->[u8;32])->[u8;32] {
    let mut data=[0;164];
    data[..8].copy_from_slice(b"CPCHAIN1");
    data[8..40].copy_from_slice(&chain);
    data[40..].copy_from_slice(manifest);
    hash(&data)
}

pub fn journal(policy:[u8;32],size:u64,epoch:u32,chain:[u8;32])->Vec<u8> {
    let mut result=Vec::with_capacity(84);
    result.extend_from_slice(b"CPCARRY1");
    result.extend_from_slice(&policy);
    result.extend_from_slice(&size.to_be_bytes());
    result.extend_from_slice(&epoch.to_be_bytes());
    result.extend_from_slice(&chain);
    result
}
