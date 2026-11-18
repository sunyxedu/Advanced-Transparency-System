use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=CT_MAPPER_LIB");
    println!("cargo:rerun-if-env-changed=CT_RV_LIBGCC");
    let archive = PathBuf::from(env::var_os("CT_MAPPER_LIB").expect("set CT_MAPPER_LIB to libctmapper.a"));
    assert!(archive.is_file(), "missing translated mapper archive");
    println!("cargo:rerun-if-changed={}",archive.display());
    println!("cargo:rustc-link-search=native={}",archive.parent().unwrap().display());
    println!("cargo:rustc-link-lib=static=ctmapper");
    println!("cargo:rerun-if-env-changed=CT_SNAPSHOT_LINK");
    if let Some(path) = env::var_os("CT_SNAPSHOT_LINK") {
        let script = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}",script.display());
        println!("cargo:rustc-link-arg=-T{}",script.display());
    }
    if let Some(path) = env::var_os("CT_RV_LIBGCC") {
        let library = PathBuf::from(path);
        println!("cargo:rustc-link-search=native={}",library.parent().unwrap().display());
        println!("cargo:rustc-link-lib=static=gcc");
    }
}
