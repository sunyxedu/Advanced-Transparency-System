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

#[test]
fn latest_current_historical_absent_and_detached_cli() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ats"))
        .arg("replay")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"op":"append","key":"alice","value":"old"}
{"op":"append","key":"alice","value":"new"}
{"op":"latest","key":"alice"}
{"op":"latest","key":"alice","size":1}
{"op":"latest","key":"missing"}
{"op":"suffix_absence","key":"alice","start":2}
{"op":"suffix_absence","key":"missing","start":0}
"#,
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert!(rows.iter().all(|r| r["ok"] == true));
    assert_eq!(rows[2]["result"]["proof"]["latest"]["record"]["index"], 1);
    assert_eq!(rows[3]["result"]["proof"]["latest"]["record"]["index"], 0);
    assert!(rows[4]["result"]["proof"]["latest"].is_null());
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ats-latest-cli-{}-{unique}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let cp = dir.join("checkpoint.json");
    let proof = dir.join("proof.json");
    for (row, key) in [(2, "alice"), (3, "alice"), (4, "missing")] {
        std::fs::write(
            &cp,
            serde_json::to_vec(&rows[row]["result"]["checkpoint"]).unwrap(),
        )
        .unwrap();
        std::fs::write(
            &proof,
            serde_json::to_vec(&rows[row]["result"]["proof"]).unwrap(),
        )
        .unwrap();
        let run = |key: &str| {
            Command::new(env!("CARGO_BIN_EXE_ats"))
                .arg("verify-latest")
                .arg(&cp)
                .arg(key)
                .arg(&proof)
                .output()
                .unwrap()
        };
        assert!(run(key).status.success());
        // An empty-subtree proof may also prove absence for another absent key.
        let invalid_key = if row == 4 { "alice" } else { "wrong-key" };
        assert!(!run(invalid_key).status.success());
    }
    std::fs::write(
        &cp,
        serde_json::to_vec(&rows[5]["result"]["checkpoint"]).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &proof,
        serde_json::to_vec(&rows[5]["result"]["proof"]).unwrap(),
    )
    .unwrap();
    let suffix = |start: &str| {
        Command::new(env!("CARGO_BIN_EXE_ats"))
            .arg("verify-suffix-absence")
            .arg(&cp)
            .arg("alice")
            .arg(start)
            .arg(&proof)
            .output()
            .unwrap()
    };
    assert!(suffix("2").status.success());
    assert!(!suffix("1").status.success());
    assert!(!suffix("3").status.success());
    std::fs::remove_dir_all(dir).unwrap();
}
