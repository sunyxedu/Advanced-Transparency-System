use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn demo_journal_runs_and_exports_verifiable_objects() {
    let output = Command::new(env!("CARGO_BIN_EXE_ats"))
        .args(["replay", "examples/demo.jsonl"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 12);
    assert!(rows.iter().all(|r| r["ok"] == true));
    let cp = serde_json::from_value(rows[4]["result"].clone()).unwrap();
    let proof = serde_json::from_value(rows[5]["result"]["proof"].clone()).unwrap();
    ats::dictionary::verify_lookup(&cp, b"alice", &proof).unwrap();

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ats-cli-{}-{unique}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let cp_path = dir.join("checkpoint.json");
    let proof_path = dir.join("proof.json");
    std::fs::write(&cp_path, serde_json::to_vec(&cp).unwrap()).unwrap();
    std::fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let run = |key: &str| {
        Command::new(env!("CARGO_BIN_EXE_ats"))
            .arg("verify-lookup")
            .arg(&cp_path)
            .arg(key)
            .arg(&proof_path)
            .output()
            .unwrap()
    };
    assert!(run("alice").status.success());
    assert!(!run("wrong-key").status.success());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_request_does_not_mutate_the_journal() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ats"))
        .arg("replay")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{\"op\":\"append\",\"key\":\"a\",\"value\":\"v\",\"unknown\":1}\n{\"op\":\"checkpoint\"}\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let rows: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows[0]["ok"], false);
    assert_eq!(rows[1]["result"]["log"]["size"], 0);
}
