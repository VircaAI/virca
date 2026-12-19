// SPDX-License-Identifier: AGPL-3.0-only

//! Embeds the VIRCA library (`library/base.yaml`, `library/addons`, `library/functions`, `library/books`,
//! `library/pages`)
//! into vserv (`$OUT_DIR/library_files.rs`), the AI prompt catalog (`library/prompts/*.md`) into
//! `$OUT_DIR/prompt_files.rs`, the license texts (`LICENSES/*.txt`) into `$OUT_DIR/license_files.rs`,
//! and the built Web UI (`web/dist/`) into `$OUT_DIR/web_assets.rs`.
//! Also sets `VSERV_VERSION_LINE`, the first line of `vserv version`.

use std::path::{Path, PathBuf};

fn walk_ext(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk_ext(&p, exts, out);
        } else if p.extension().and_then(|e| e.to_str()).is_some_and(|e| exts.contains(&e)) {
            out.push(p);
        }
    }
}

fn walk_all(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk_all(&p, out);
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
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "json" | "map" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Text assets are stored gzip-compressed only; vserv inflates them for clients that refuse gzip.
fn compressible(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        "html" | "js" | "mjs" | "css" | "svg" | "json" | "txt" | "xml" | "map"
    )
}

const PLACEHOLDER_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>VIRCA Web UI not built</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 3rem auto; max-width: 40rem; padding: 0 1.25rem; color: #0f172a; background: #f8fafc; line-height: 1.6; }
    .card { background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 1.5rem; }
    pre { background: #0f172a; color: #f8fafc; padding: 0.9rem 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.875rem; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <div class="card">
    <h1>VIRCA Web UI assets are not embedded</h1>
    <p>This <code>vserv</code> binary was built without <code>web/dist/</code>. Build the frontend bundle and rebuild <code>vserv</code>:</p>
    <pre>npm --prefix web ci
npm --prefix web run build
cargo build --release --locked -p vserv</pre>
    <p>For live frontend development against this server, run:</p>
    <pre>npm --prefix web run dev</pre>
  </div>
</body>
</html>
"#;

fn emit_library(out_dir: &Path) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../library");
    let mut files = Vec::new();
    walk_ext(&root, &["yaml", "book", "page"], &mut files);
    let mut src = String::from("pub const FILES: &[(&str, &str)] = &[\n");
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let abs = f.canonicalize().unwrap();
        src.push_str(&format!("    ({rel:?}, include_str!({:?})),\n", abs.to_string_lossy()));
    }
    src.push_str("];\n");
    std::fs::write(out_dir.join("library_files.rs"), src).unwrap();
}

fn emit_prompts(out_dir: &Path) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../library/prompts");
    let mut files = Vec::new();
    walk_ext(&root, &["md"], &mut files);
    let mut src = String::from("pub const PROMPTS: &[(&str, &str)] = &[\n");
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let abs = f.canonicalize().unwrap();
        src.push_str(&format!("    ({rel:?}, include_str!({:?})),\n", abs.to_string_lossy()));
    }
    src.push_str("];\n");
    std::fs::write(out_dir.join("prompt_files.rs"), src).unwrap();
}

fn env_is_1(key: &str) -> bool {
    println!("cargo:rerun-if-env-changed={key}");
    std::env::var(key).as_deref() == Ok("1")
}

const HOW_TO_BUILD_WEB: &str = "run `npm --prefix web ci && npm --prefix web run build`";

/// Fails the build unless `index.html` loads at least one asset and every `assets/` file it names
/// exists, so a half-written or emptied `web/dist` is never embedded.
fn check_index(web_dist: &Path, index_html: &Path) {
    let html = std::fs::read_to_string(index_html).unwrap_or_default();
    let mut refs = 0;
    for attr in ["src=\"", "href=\""] {
        for (i, _) in html.match_indices(attr) {
            let value = &html[i + attr.len()..];
            let value = &value[..value.find('"').unwrap_or(value.len())];
            let rel = value.trim_start_matches("./").trim_start_matches('/');
            if !rel.starts_with("assets/") {
                continue;
            }
            refs += 1;
            if !web_dist.join(rel).is_file() {
                panic!("web/dist/index.html references missing {value}; web/dist is stale or incomplete: {HOW_TO_BUILD_WEB}");
            }
        }
    }
    if refs == 0 {
        panic!("web/dist/index.html is empty or loads no assets/ files: {HOW_TO_BUILD_WEB}");
    }
}

/// Fails the build unless every file in Vite's `web/dist/.vite/manifest.json` exists and has
/// content. `index.html` names only the entry files; the manifest also lists the chunks that are
/// loaded on demand.
fn check_manifest(web_dist: &Path, manifest: &Path) {
    let text = std::fs::read_to_string(manifest)
        .unwrap_or_else(|e| panic!("cannot read web/dist/.vite/manifest.json ({e}): {HOW_TO_BUILD_WEB}"));
    let chunks: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("web/dist/.vite/manifest.json is not a Vite manifest ({e}): {HOW_TO_BUILD_WEB}"));
    if chunks.is_empty() {
        panic!("web/dist/.vite/manifest.json lists no files: {HOW_TO_BUILD_WEB}");
    }
    for (key, chunk) in &chunks {
        if !chunk["file"].is_string() {
            panic!("web/dist/.vite/manifest.json entry {key} has no file: {HOW_TO_BUILD_WEB}");
        }
        let lists = ["css", "assets"].into_iter().filter_map(|k| chunk[k].as_array()).flatten();
        for rel in std::iter::once(&chunk["file"]).chain(lists).filter_map(|v| v.as_str()) {
            let len = std::fs::metadata(web_dist.join(rel)).ok().filter(|m| m.is_file()).map(|m| m.len());
            if len.unwrap_or(0) == 0 {
                let what = if len.is_none() { "missing" } else { "empty" };
                panic!("web/dist/.vite/manifest.json lists {what} {rel} (from {key}); web/dist is stale or incomplete: {HOW_TO_BUILD_WEB}");
            }
        }
    }
}

/// The source fingerprint `npm run build` writes to `web/dist/.vite/virca-web-fingerprint.json`
/// (see `web/scripts/web-fingerprint.mjs`), or "" when the bundle was built some other way.
fn web_inputs_fingerprint(fingerprint: &Path) -> String {
    let text = std::fs::read_to_string(fingerprint).unwrap_or_default();
    let Some(i) = text.find("\"inputs\"") else { return String::new() };
    text[i + 8..]
        .split('"')
        .nth(1)
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_default()
        .to_string()
}

fn gzip_best(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

/// A strong validator for the identity bytes of an asset: the first 96 bits of their SHA-256.
fn etag_of(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)[..12].iter().map(|b| format!("{b:02x}")).collect()
}

fn emit_web_assets(out_dir: &Path) {
    let web_dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    println!("cargo:rerun-if-changed={}", web_dist.display());
    let index_html = web_dist.join("index.html");
    println!("cargo:rerun-if-changed={}", index_html.display());
    let manifest = web_dist.join(".vite/manifest.json");
    let fingerprint = web_dist.join(".vite/virca-web-fingerprint.json");

    // A release build embeds the real UI unless VSERV_ALLOW_PLACEHOLDER_WEB=1; VSERV_REQUIRE_WEB=1
    // demands it in any profile and wins over the opt-out.
    let release = std::env::var("PROFILE").as_deref() == Ok("release");
    let force = env_is_1("VSERV_REQUIRE_WEB");
    let allow_placeholder = env_is_1("VSERV_ALLOW_PLACEHOLDER_WEB");
    let require_web = force || (release && !allow_placeholder);

    let mut src = String::new();
    if index_html.is_file() {
        // Not embedded, but they decide whether this build passes and what WEB_STAMP says.
        println!("cargo:rerun-if-changed={}", manifest.display());
        println!("cargo:rerun-if-changed={}", fingerprint.display());
        check_index(&web_dist, &index_html);
        check_manifest(&web_dist, &manifest);
        let gz_dir = out_dir.join("web-gz");
        let mut files = Vec::new();
        walk_all(&web_dist, &mut files);
        src.push_str("pub const WEB_EMBEDDED: bool = true;\n");
        src.push_str(&format!(
            "pub const WEB_STAMP: &str = \"{}+{}\";\n",
            std::env::var("CARGO_PKG_VERSION").unwrap(),
            web_inputs_fingerprint(&fingerprint)
        ));
        src.push_str("pub const ASSETS: &[(&str, &str, bool, &str, &[u8])] = &[\n");
        for f in &files {
            let rel = f.strip_prefix(&web_dist).unwrap().to_string_lossy().replace('\\', "/");
            // Build metadata such as `.vite/` is never served.
            if rel.split('/').any(|seg| seg.starts_with('.')) {
                continue;
            }
            println!("cargo:rerun-if-changed={}", f.display());
            let mime = mime_for(f);
            let raw = std::fs::read(f).unwrap();
            let etag = etag_of(&raw);
            let (gzipped, path) = if compressible(f) {
                let gz = gz_dir.join(format!("{rel}.gz"));
                std::fs::create_dir_all(gz.parent().unwrap()).unwrap();
                std::fs::write(&gz, gzip_best(&raw)).unwrap();
                (true, gz)
            } else {
                (false, f.canonicalize().unwrap())
            };
            src.push_str(&format!(
                "    ({rel:?}, {mime:?}, {gzipped}, {etag:?}, include_bytes!({:?})),\n",
                path.to_string_lossy()
            ));
        }
        src.push_str("];\n");
    } else if require_web {
        if force {
            panic!("web/dist/index.html is missing and VSERV_REQUIRE_WEB=1: {HOW_TO_BUILD_WEB}");
        }
        panic!(
            "web/dist/index.html is missing and release builds embed the Web UI: {HOW_TO_BUILD_WEB} first, \
             or set VSERV_ALLOW_PLACEHOLDER_WEB=1 to build a vserv that serves a \"Web UI not built\" page"
        );
    } else {
        src.push_str("pub const WEB_EMBEDDED: bool = false;\n");
        src.push_str("pub const WEB_STAMP: &str = \"\";\n");
        src.push_str(&format!(
            "pub const ASSETS: &[(&str, &str, bool, &str, &[u8])] = &[\n    (\"index.html\", \"text/html; charset=utf-8\", false, {:?}, {PLACEHOLDER_HTML:?}.as_bytes()),\n];\n",
            etag_of(PLACEHOLDER_HTML.as_bytes())
        ));
    }

    src.push_str(
        r#"
/// An embedded file. When `gzipped`, `bytes` is the gzip stream of the file; `etag` (unquoted)
/// always identifies its identity bytes.
pub struct Asset {
    pub mime: &'static str,
    pub gzipped: bool,
    pub etag: &'static str,
    pub bytes: &'static [u8],
}

pub fn get(path: &str) -> Option<Asset> {
    ASSETS.iter().find(|(p, ..)| *p == path).map(|(_, mime, gzipped, etag, bytes)| Asset { mime, gzipped: *gzipped, etag, bytes })
}
"#,
    );

    std::fs::write(out_dir.join("web_assets.rs"), src).unwrap();
}

/// Every license text under `LICENSES/` (`$OUT_DIR/license_files.rs`), served at `/legal/LICENSES/<file>`.
fn emit_licenses(out_dir: &Path) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../LICENSES");
    let mut files = Vec::new();
    walk_ext(&root, &["txt"], &mut files);
    let mut src = String::from("pub const LICENSE_FILES: &[(&str, &str)] = &[\n");
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
        let name = f.file_name().unwrap().to_string_lossy();
        let abs = f.canonicalize().unwrap();
        src.push_str(&format!("    ({name:?}, include_str!({:?})),\n", abs.to_string_lossy()));
    }
    src.push_str("];\n");
    std::fs::write(out_dir.join("license_files.rs"), src).unwrap();
}

fn main() {
    let var = |k: &str| std::env::var(k).unwrap();
    println!(
        "cargo:rustc-env=VSERV_VERSION_LINE=vserv {} ({}/{})",
        var("CARGO_PKG_VERSION"),
        var("CARGO_CFG_TARGET_OS"),
        var("CARGO_CFG_TARGET_ARCH")
    );
    let out_dir = PathBuf::from(var("OUT_DIR"));
    emit_library(&out_dir);
    emit_prompts(&out_dir);
    emit_licenses(&out_dir);
    emit_web_assets(&out_dir);
}
