// SPDX-License-Identifier: AGPL-3.0-only

#[allow(dead_code)]
mod source {
    include!("src/source.rs");
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::compile_protos("proto/virca.proto")?;
    tonic_build::compile_protos("proto/pilot.proto")?;

    // AGPL-3.0 section 13: a fork or modified build points users at its own Corresponding Source.
    // An official release (VSERV_OFFICIAL_RELEASE=1) must name its exact source; see resolve_source.
    println!("cargo:rerun-if-env-changed=VSERV_SOURCE_URL");
    println!("cargo:rerun-if-env-changed=VSERV_SOURCE_REV");
    println!("cargo:rerun-if-env-changed=VSERV_OFFICIAL_RELEASE");
    let url = std::env::var("VSERV_SOURCE_URL").ok();
    let rev = std::env::var("VSERV_SOURCE_REV").ok();
    let official = source::official_release(std::env::var("VSERV_OFFICIAL_RELEASE").ok().as_deref())?;
    let (url, rev) = source::resolve_source(url.as_deref(), rev.as_deref(), official)?;
    let line = source::source_line(&url, rev.as_deref());
    println!("cargo:rustc-env=VIRCA_SOURCE_URL={url}");
    println!("cargo:rustc-env=VIRCA_SOURCE_REV={}", rev.unwrap_or_default());
    println!("cargo:rustc-env=VIRCA_SOURCE_LINE={line}");
    Ok(())
}
