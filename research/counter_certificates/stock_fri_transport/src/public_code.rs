use crate::control::Control;
use crate::native::suite;
use anyhow::{ensure, Result};
use risc0_circuit_recursion::CIRCUIT;
use risc0_zkp::{
    adapter::TapsProvider,
    core::{
        digest::Digest,
        ntt::{evaluate_ntt, expand, interpolate_ntt},
    },
    field::{
        baby_bear::{BabyBearElem as Fp, P},
        Elem,
    },
    INV_RATE, MAX_CYCLES_PO2,
};
use std::{fs, path::Path, sync::Arc, thread, time::Instant};

pub fn generate(
    program: &Path,
    log: usize,
    width: usize,
    threads: usize,
    expected: Digest,
    layer: &Path,
    full: &Path,
) -> Result<()> {
    ensure!(
        log > 0 && log <= MAX_CYCLES_PO2 && threads > 0,
        "incorrect public recursion dimensions"
    );
    let raw = fs::read(program)?;
    let cols = CIRCUIT.code_size();
    let n = 1usize << log;
    let domain = INV_RATE * n;
    ensure!(
        width.is_power_of_two()
            && width <= domain
            && raw.len() % (4 * cols) == 0
            && raw.len() / 4 <= n * cols,
        "wrong registered recursion code input"
    );
    let start = Instant::now();
    let words: Vec<_> = raw
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    ensure!(
        words.iter().all(|&v| v < P),
        "noncanonical recursion program field word"
    );
    let code = Arc::new(words);
    let mut planes: Vec<_> = (0..cols).map(|_| vec![Fp::ZERO; domain]).collect();
    let group = cols.div_ceil(threads);
    thread::scope(|s| {
        for (chunk, plane_group) in planes.chunks_mut(group).enumerate() {
            let code = Arc::clone(&code);
            s.spawn(move || {
                for (j, plane) in plane_group.iter_mut().enumerate() {
                    let col = chunk * group + j;
                    let mut coeffs = vec![Fp::ZERO; n];
                    for (t, row) in code.chunks_exact(cols).enumerate() {
                        coeffs[t] = Fp::new(row[col]);
                    }
                    interpolate_ntt::<Fp, Fp>(&mut coeffs);
                    let mut power = Fp::ONE;
                    for k in 0..n {
                        let i = k.reverse_bits() >> (usize::BITS - log as u32);
                        coeffs[i] *= power;
                        power *= Fp::new(3);
                    }
                    expand(plane, &coeffs, INV_RATE.ilog2() as usize);
                    evaluate_ntt::<Fp, Fp>(plane, INV_RATE.ilog2() as usize);
                }
            });
        }
    });
    let fft_time = start.elapsed();
    let mut roots = vec![Digest::ZERO; width];
    let group = width.div_ceil(threads);
    let block = domain / width;
    thread::scope(|s| {
        for (part, roots) in roots.chunks_mut(group).enumerate() {
            let planes = &planes;
            s.spawn(move || {
                let hash = suite();
                let mut row = vec![Fp::ZERO; cols];
                let mut terms = vec![Digest::ZERO; block];
                for (j, root) in roots.iter_mut().enumerate() {
                    let first = (part * group + j) * block;
                    for (i, leaf) in terms.iter_mut().enumerate() {
                        for (v, plane) in row.iter_mut().zip(planes) {
                            *v = plane[first + i];
                        }
                        *leaf = *hash.hashfn.hash_elem_slice(&row);
                    }
                    let mut size = block;
                    while size > 1 {
                        for i in 0..size / 2 {
                            terms[i] = *hash.hashfn.hash_pair(&terms[2 * i], &terms[2 * i + 1]);
                        }
                        size /= 2;
                    }
                    *root = terms[0];
                }
            });
        }
    });
    let bank = Control::from_layer(domain, roots, &expected)?;
    let hashed = start.elapsed();
    bank.write(layer)?;
    bank.write_full(full, &planes)?;
    println!("native_program_rows={} lde_rows={} columns={} level={} threads={} fft_ms={} hash_ms={} write_ms={}",
             code.len()/cols,domain,cols,width,threads,fft_time.as_millis(),(hashed-fft_time).as_millis(),
             (start.elapsed()-hashed).as_millis());
    Ok(())
}
