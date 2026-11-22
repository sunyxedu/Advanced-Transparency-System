//! Attach a depth-first stream of original SDK page openings with a single active path.
use anyhow::{bail, ensure, Context, Result};
use risc0_circuit_rv32im::execute::MEMORY_PAGES;
use risc0_zkvm::sha::Digest;
use serde::Serialize;
use std::io::{self, Read};

#[allow(dead_code)]
#[path = "../vm_pages.rs"]
mod pages;

#[derive(Default, Serialize)]
struct Cost {
    pages: usize,
    siblings: usize,
    changed_pages: usize,
    old_forks: usize,
    changed_forks: usize,
    deepest_node: usize,
}

fn read<const N: usize>(stream: &mut impl Read) -> Result<[u8; N]> {
    let mut data = [0; N];
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn digest(stream: &mut impl Read) -> Result<Digest> {
    let value = Digest::from(read::<32>(stream)?);
    ensure!(pages::canonical(&value), "noncanonical SDK digest");
    Ok(value)
}

fn walk(
    stream: &mut impl Read,
    depth: usize,
    height: usize,
    cost: &mut Cost,
) -> Result<(Digest, Digest, bool)> {
    cost.deepest_node = cost.deepest_node.max(depth);
    match read::<1>(stream)?[0] {
        0 => {
            let value = digest(stream)?;
            cost.siblings += 1;
            Ok((value, value, false))
        }
        flag @ (1 | 2) => {
            ensure!(height == 0, "page at a non-leaf position");
            let old = digest(stream)?;
            let new = if flag == 2 { digest(stream)? } else { old };
            ensure!(flag == 1 || old != new, "redundant changed page");
            cost.pages += 1;
            cost.changed_pages += usize::from(old != new);
            Ok((old, new, true))
        }
        3 => {
            ensure!(height > 0, "children of a single page");
            let (a, b, l) = walk(stream, depth + 1, height - 1, cost)?;
            let (c, d, r) = walk(stream, depth + 1, height - 1, cost)?;
            ensure!(l || r, "nonmaximal opaque frontier");
            cost.old_forks += 1;
            let old = pages::pair(a, c);
            let new = if a != b || c != d {
                cost.changed_forks += 1;
                pages::pair(b, d)
            } else {
                old
            };
            Ok((old, new, true))
        }
        _ => bail!("unknown streamed memory operation"),
    }
}

fn main() -> Result<()> {
    let input = io::stdin();
    let mut stream = input.lock();
    ensure!(
        read::<8>(&mut stream)? == *b"RVfold01" && MEMORY_PAGES.is_power_of_two(),
        "invalid native proof header"
    );
    let pre = digest(&mut stream)?;
    let post = digest(&mut stream)?;
    let mut cost = Cost::default();
    let (old, new, opened) = walk(&mut stream, 0, MEMORY_PAGES.ilog2() as usize, &mut cost)?;
    ensure!(
        opened && (old, new) == (pre, post) && stream.read(&mut [0])? == 0,
        "incorrect original memory roots"
    );
    serde_json::to_writer(io::stdout().lock(), &cost).context("streamed memory accounting")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_old_and_changed_page_to_the_exact_opaque_sibling() -> Result<()> {
        let a = Digest::new([1; 8]);
        let b = Digest::new([2; 8]);
        let c = Digest::new([3; 8]);
        let mut evidence = vec![3, 2];
        evidence.extend(a.as_bytes());
        evidence.extend(b.as_bytes());
        evidence.push(0);
        evidence.extend(c.as_bytes());
        let mut cost = Cost::default();
        let got = walk(&mut evidence.as_slice(), 0, 1, &mut cost)?;
        assert_eq!(got, (pages::pair(a, c), pages::pair(b, c), true));
        assert_eq!(
            (
                cost.pages,
                cost.siblings,
                cost.old_forks,
                cost.changed_forks
            ),
            (1, 1, 1, 1)
        );
        Ok(())
    }

    #[test]
    fn rejects_redundant_or_misplaced_openings() {
        let mut only_opaque = vec![3, 0];
        only_opaque.extend([0; 32]);
        only_opaque.push(0);
        only_opaque.extend([0; 32]);
        assert!(walk(&mut only_opaque.as_slice(), 0, 1, &mut Cost::default()).is_err());
        let mut repeated = vec![2];
        repeated.extend([0; 64]);
        assert!(walk(&mut repeated.as_slice(), 0, 0, &mut Cost::default()).is_err());
        assert!(walk(&mut [1u8].as_slice(), 0, 1, &mut Cost::default()).is_err());
        assert!(walk(&mut [3u8].as_slice(), 0, 0, &mut Cost::default()).is_err());
    }
}
