mod native;

use anyhow::{ensure, Result};
use native::{native_parts, receipt_bytes, Proof};
use std::{env, fs};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    match &args[1..] {
        [mode, input, output] if mode == "native" => {
            let receipt = fs::read(input)?;
            let (words,tail) = native_parts(&receipt)?;
            let proof = Proof::parse(&words)?;
            let reproduced = receipt_bytes(&proof.emit(),tail);
            ensure!(receipt == reproduced, "changed original receipt");
            fs::write(output,reproduced)?;
            for t in proof.tables {
                let positions = t.rows.keys().copied().collect();
                let (sides,absent) = t.cut(&positions);
                println!("rows={} columns={} queried={} cut={} cap-absent={}",
                         t.n,t.cols,t.rows.len(),sides.len(),absent.len());
            }
        }
        _ => anyhow::bail!("usage: stock-fri-transport native INPUT RECEIPT"),
    }
    Ok(())
}
