// SPDX-License-Identifier: AGPL-3.0-only

//! Sets `VPILOT_VERSION_LINE`, the first line of `vpilot version`, as one constant that packaging can
//! find in a binary built for another platform (`release_check_version` in packaging/lib.sh), and
//! embeds the VPILOT console web app (`web/dist-pilot/`, built by `npm --prefix web run build`) into
//! `$OUT_DIR/pilot_web_assets.rs`.
//!
//! A release build needs the web app unless `VSERV_ALLOW_PLACEHOLDER_WEB=1`; `VSERV_REQUIRE_WEB=1`
//! demands it in any profile (the same switches as vserv's Web UI).

use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn mime_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json; charset=utf-8",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn env_is_1(k: &str) -> bool {
    println!("cargo:rerun-if-env-changed={k}");
    std::env::var(k).as_deref() == Ok("1")
}

const PLACEHOLDER: &str = "<!doctype html><meta charset=utf-8><title>VPILOT</title>\
<p>This <code>vpilot</code> binary was built without the console web app. Run \
<code>npm --prefix web ci &amp;&amp; npm --prefix web run build</code> and rebuild vpilot.</p>";

fn emit_web_assets(out_dir: &Path) {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist-pilot");
    println!("cargo:rerun-if-changed={}", dist.display());
    let index = dist.join("index.html");
    println!("cargo:rerun-if-changed={}", index.display());
    let release = std::env::var("PROFILE").as_deref() == Ok("release");
    let require = env_is_1("VSERV_REQUIRE_WEB") || (release && !env_is_1("VSERV_ALLOW_PLACEHOLDER_WEB"));
    let mut src = String::new();
    src.push_str(&format!("pub const PLACEHOLDER: &str = {PLACEHOLDER:?};\n"));
    if index.is_file() {
        let mut files = Vec::new();
        walk(&dist, &mut files);
        src.push_str("pub const WEB_EMBEDDED: bool = true;\n");
        src.push_str("pub static FILES: &[(&str, &str, &[u8])] = &[\n");
        for f in files {
            let rel = f.strip_prefix(&dist).unwrap().to_string_lossy().replace('\\', "/");
            if rel.starts_with(".vite/") {
                continue;
            }
            let abs = f.canonicalize().unwrap();
            src.push_str(&format!(
                "    ({rel:?}, {:?}, include_bytes!({:?})),\n",
                mime_for(&f),
                abs.display().to_string()
            ));
        }
        src.push_str("];\n");
    } else if require {
        panic!("web/dist-pilot/index.html is missing: run `npm --prefix web ci && npm --prefix web run build`");
    } else {
        src.push_str("pub const WEB_EMBEDDED: bool = false;\n");
        src.push_str("pub static FILES: &[(&str, &str, &[u8])] = &[];\n");
    }
    std::fs::write(out_dir.join("pilot_web_assets.rs"), src).unwrap();
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |k: &str| std::env::var(k).unwrap();
    println!(
        "cargo:rustc-env=VPILOT_VERSION_LINE=vpilot {} ({}/{})",
        var("CARGO_PKG_VERSION"),
        var("CARGO_CFG_TARGET_OS"),
        var("CARGO_CFG_TARGET_ARCH")
    );
    emit_web_assets(Path::new(&var("OUT_DIR")));
}
