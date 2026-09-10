use std::{path::Path, process::Command};

const REVISION: &str = "58da08bdb4489d4ca57f00c90595c3d58484d052";

fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        output.status.success(),
        "upstream revision check failed: {args:?}"
    );
    output.stdout
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tmp/third-party/rokoko")
        .canonicalize()
        .expect("clone the pinned upstream checkout as described in README.md");
    let head = git(&root, &["rev-parse", "HEAD"]);
    assert_eq!(String::from_utf8(head).unwrap().trim(), REVISION);
    git(&root, &["diff", "--quiet"]);
    git(&root, &["diff", "--cached", "--quiet"]);
    println!("cargo:rustc-env=ROKOKO_REVISION={REVISION}");
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/HEAD").display()
    );
    for file in git(&root, &["ls-files", "-z"])
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
    {
        let path = root.join(std::str::from_utf8(file).expect("UTF-8 upstream paths"));
        if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}
