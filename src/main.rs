//! JSON-lines research runner and detached proof verifier.
use ats::{
    dictionary::{self, Checkpoint, Dictionary, Record},
    log,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
};

const MAX_INPUT: u64 = 16 * 1024 * 1024;
type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Append {
        key: String,
        value: String,
    },
    Checkpoint,
    Lookup {
        key: String,
        size: Option<u64>,
    },
    Latest {
        key: String,
        size: Option<u64>,
    },
    SuffixAbsence {
        key: String,
        start: u64,
        size: Option<u64>,
    },
    Inclusion {
        index: u64,
        size: Option<u64>,
    },
    Consistency {
        old: u64,
        new: Option<u64>,
    },
    Audit {
        old: u64,
        new: Option<u64>,
    },
}

fn process(state: &mut Dictionary, request: Request) -> AnyResult<Value> {
    Ok(match request {
        Request::Append { key, value } => {
            json!({ "index": state.append(key.as_bytes(), value.as_bytes())? })
        }
        Request::Checkpoint => json!(state.checkpoint()),
        Request::Lookup { key, size } => {
            if size.is_some_and(|s| s != state.len()) {
                let prefix = state.prefix(size.expect("size present"))?;
                json!({ "checkpoint": prefix.checkpoint(), "proof": prefix.lookup(key.as_bytes()) })
            } else {
                json!({ "checkpoint": state.checkpoint(), "proof": state.lookup(key.as_bytes()) })
            }
        }
        Request::Latest { key, size } => {
            if size.is_some_and(|s| s != state.len()) {
                let prefix = state.prefix(size.expect("size present"))?;
                json!({ "checkpoint": prefix.checkpoint(), "proof": prefix.latest(key.as_bytes()) })
            } else {
                json!({ "checkpoint": state.checkpoint(), "proof": state.latest(key.as_bytes()) })
            }
        }
        Request::SuffixAbsence { key, start, size } => {
            if size.is_some_and(|s| s != state.len()) {
                let prefix = state.prefix(size.expect("size present"))?;
                json!({ "checkpoint": prefix.checkpoint(), "start": start, "proof": prefix.prove_suffix_absence(key.as_bytes(), start)? })
            } else {
                json!({ "checkpoint": state.checkpoint(), "start": start, "proof": state.prove_suffix_absence(key.as_bytes(), start)? })
            }
        }
        Request::Inclusion { index, size } => {
            let size = size.unwrap_or(state.len());
            let proof = state.log().prove_inclusion(index, size)?;
            json!({ "checkpoint": state.log().checkpoint_at(size)?, "record": state.records()[index as usize], "proof": proof })
        }
        Request::Consistency { old, new } => {
            let new = new.unwrap_or(state.len());
            let proof = state.log().prove_consistency(old, new)?;
            json!({ "old": state.log().checkpoint_at(old)?, "new": state.log().checkpoint_at(new)?, "proof": proof })
        }
        Request::Audit { old, new } => {
            let new = new.unwrap_or(state.len());
            let proof = state.prove_audit(old, new)?;
            json!({ "old": state.prefix(old)?.checkpoint(), "new": state.prefix(new)?.checkpoint(), "proof": proof })
        }
    })
}

fn replay(mut input: impl BufRead) -> AnyResult<()> {
    let mut state = Dictionary::new();
    let mut output = io::BufWriter::new(io::stdout().lock());
    let mut failed = false;
    loop {
        let mut bytes = Vec::new();
        let read = (&mut input)
            .take(MAX_INPUT + 1)
            .read_until(b'\n', &mut bytes)?;
        if read == 0 {
            break;
        }
        if read as u64 > MAX_INPUT {
            return Err("JSON line exceeds 16 MiB".into());
        }
        if bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let result = serde_json::from_slice(&bytes)
            .map_err(Into::into)
            .and_then(|r| process(&mut state, r));
        let reply = match result {
            Ok(value) => json!({ "ok": true, "result": value }),
            Err(error) => {
                failed = true;
                json!({ "ok": false, "error": error.to_string() })
            }
        };
        serde_json::to_writer(&mut output, &reply)?;
        writeln!(output)?;
        output.flush()?;
    }
    if failed {
        Err("one or more requests failed".into())
    } else {
        Ok(())
    }
}

fn read_json<T: DeserializeOwned>(path: &str) -> AnyResult<T> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err("proof input exceeds 16 MiB".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn run() -> AnyResult<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["replay"] => replay(io::stdin().lock()),
        ["replay", file] => replay(BufReader::new(File::open(file)?)),
        ["verify-lookup", checkpoint, key, proof] => {
            dictionary::verify_lookup(
                &read_json::<Checkpoint>(checkpoint)?,
                key.as_bytes(),
                &read_json(proof)?,
            )?;
            println!("{{\"verified\":true}}");
            Ok(())
        }
        ["verify-latest", checkpoint, key, proof] => {
            dictionary::verify_latest(
                &read_json::<Checkpoint>(checkpoint)?,
                key.as_bytes(),
                &read_json(proof)?,
            )?;
            println!("{{\"verified\":true}}");
            Ok(())
        }
        ["verify-suffix-absence", checkpoint, key, start, proof] => {
            dictionary::verify_suffix_absence(
                &read_json::<Checkpoint>(checkpoint)?,
                key.as_bytes(),
                start.parse()?,
                &read_json(proof)?,
            )?;
            println!("{{\"verified\":true}}");
            Ok(())
        }
        ["verify-inclusion", checkpoint, index, record, proof] => {
            let record: Record = read_json(record)?;
            let index: u64 = index.parse()?;
            if index != record.index {
                return Err("record index mismatch".into());
            }
            log::verify_inclusion(
                &read_json(checkpoint)?,
                index,
                &record.encode(),
                &read_json(proof)?,
            )?;
            println!("{{\"verified\":true}}");
            Ok(())
        }
        ["verify-consistency", old, new, proof] => {
            log::verify_consistency(&read_json(old)?, &read_json(new)?, &read_json(proof)?)?;
            println!("{{\"verified\":true}}");
            Ok(())
        }
        ["verify-audit", old, new, proof] => {
            dictionary::verify_audit(&read_json(old)?, &read_json(new)?, &read_json(proof)?)?;
            println!("{{\"verified\":true}}");
            Ok(())
        }
        [] | ["help"] | ["--help"] => {
            println!(
                "ats replay [commands.jsonl]\nats verify-lookup CHECKPOINT KEY PROOF\nats verify-latest CHECKPOINT KEY PROOF\nats verify-suffix-absence CHECKPOINT KEY START PROOF\nats verify-inclusion LOG_CHECKPOINT INDEX RECORD PROOF\nats verify-consistency OLD_LOG_CHECKPOINT NEW_LOG_CHECKPOINT PROOF\nats verify-audit OLD_CHECKPOINT NEW_CHECKPOINT PROOF\n\nCheckpoint files must be authenticated independently. Replay is an in-memory\nresearch runner; retain the input journal to reconstruct its state."
            );
            Ok(())
        }
        _ => Err("invalid arguments; run ats --help".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ats: {error}");
        std::process::exit(1);
    }
}
