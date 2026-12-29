use std::{env, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=native/Keys.swift");
    if env::var("CARGO_CFG_TARGET_OS").unwrap() != "macos"
        || env::var_os("CARGO_FEATURE_NATIVE").is_none()
    {
        return;
    }
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => panic!("Unsupported macOS architecture"),
    };
    let out = env::var("OUT_DIR").unwrap();
    let status = Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-O",
            "-module-cache-path",
            &format!("{out}/modules"),
            "-target",
            &format!("{arch}-apple-macosx12.0"),
            "-parse-as-library",
            "-emit-library",
            "-static",
            "native/Keys.swift",
            "-o",
            &format!("{out}/libbskeys.a"),
        ])
        .status()
        .expect("Install Xcode command line tools");
    assert!(status.success(), "Swift compilation failed");
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static=bskeys");
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    let path = Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
        .unwrap();
    let compiler = String::from_utf8(path.stdout).unwrap();
    let usr = std::path::Path::new(compiler.trim())
        .ancestors()
        .nth(2)
        .unwrap();
    println!(
        "cargo:rustc-link-search=native={}/lib/swift/macosx",
        usr.display()
    );
    for framework in ["Foundation", "CryptoKit", "LocalAuthentication", "Security"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
