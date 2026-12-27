//! Builds the macOS supervisor into OUT_DIR. Maturin copies it into the package
//! because it does not ship a `bin` target next to an extension module.

use std::{collections::BTreeSet, env, fs, path::PathBuf, process::Command};

const NAME: &str = "nono-py-supervisor";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=crates/nono-py-exec");
    if var("CARGO_CFG_TARGET_OS") != "macos" {
        return;
    }

    let out = PathBuf::from(var("OUT_DIR"));
    let target = var("TARGET");
    // A separate target directory avoids a deadlock on the outer build lock.
    let target_dir = out.join("supervisor-target");
    let release = var("PROFILE") == "release";

    let mut cargo = Command::new(var("CARGO"));
    cargo
        .args([
            "build",
            "--locked",
            "--manifest-path",
            "crates/nono-py-exec/Cargo.toml",
        ])
        .args(["--bin", NAME, "--target", &target, "--target-dir"])
        .arg(&target_dir);
    if release {
        cargo.arg("--release");
    }
    let status = cargo.status().expect("cargo must start");
    assert!(status.success(), "building {NAME} failed");

    let profile = if release { "release" } else { "debug" };
    let built = target_dir.join(&target).join(profile).join(NAME);
    fs::copy(&built, out.join(NAME)).expect("the supervisor must be copied to OUT_DIR");

    // Cargo lists the sources there, including those of a local `nono`. A generated
    // source is newer than the start of this build, so it would cause another one.
    let sources = fs::read_to_string(built.with_extension("d")).expect("cargo must list sources");
    let mut inputs = BTreeSet::new();
    for source in sources_in(&sources) {
        let source = PathBuf::from(source);
        if source.starts_with(&target_dir) {
            continue;
        }
        // Cargo does not list manifests. One of them can also inherit from the
        // manifest of a workspace above it.
        let manifests = source.ancestors().skip(1).map(|dir| dir.join("Cargo.toml"));
        inputs.extend(manifests.filter(|manifest| manifest.is_file()));
        inputs.insert(source);
    }
    for input in inputs {
        println!("cargo:rerun-if-changed={}", input.display());
    }
}

/// The files after the colon in `<target>: <file> <file>`, where `\ ` is a space in a name.
fn sources_in(list: &str) -> Vec<String> {
    let files = list
        .trim_end()
        .split_once(": ")
        .map_or("", |(_, files)| files);
    let files = files.replace("\\ ", "\0");
    let names = files.split(' ').filter(|name| !name.is_empty());
    names.map(|name| name.replace('\0', " ")).collect()
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must be set by cargo"))
}
