// SPDX-License-Identifier: AGPL-3.0-only

//! Sets `VPILOT_VERSION_LINE`, the first line of `vpilot version`, as one constant that packaging can
//! find in a binary built for another platform (`release_check_version` in packaging/lib.sh).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |k: &str| std::env::var(k).unwrap();
    println!(
        "cargo:rustc-env=VPILOT_VERSION_LINE=vpilot {} ({}/{})",
        var("CARGO_PKG_VERSION"),
        var("CARGO_CFG_TARGET_OS"),
        var("CARGO_CFG_TARGET_ARCH")
    );
}
