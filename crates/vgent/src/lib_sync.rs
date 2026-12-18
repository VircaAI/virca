// SPDX-License-Identifier: AGPL-3.0-only

//! `lib/` sync: make the local function files exactly match a signed manifest from vserv.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use virca_proto::msg::{LibFile, LibFiles, LibNeed, LibSync, LibSynced};
use virca_proto::sign;

pub struct Lib {
    pub dir: PathBuf,
    /// Manifest waiting for file contents.
    pending: Option<LibSync>,
}

/// Rejects paths that could leave `lib/`.
pub(crate) fn safe_rel(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && path.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        && path.ends_with(".yaml")
}

impl Lib {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, pending: None }
    }

    /// Deletes every function file and any pending manifest: called when the action group changes,
    /// so nothing from the old group can run. Returns how many files were removed.
    pub fn clear(&mut self) -> usize {
        self.pending = None;
        let files: Vec<String> = self.local().into_keys().collect();
        files.iter().filter(|p| std::fs::remove_file(self.dir.join(p)).is_ok()).count()
    }

    /// Hashes of every `.yaml` file under `lib/` (relative `/` paths).
    pub fn local(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        walk(&self.dir, &self.dir, &mut out);
        out
    }

    pub fn digest(&self) -> String {
        let files: Vec<LibFile> = self.local().into_iter().map(|(path, sha256)| LibFile { path, sha256 }).collect();
        sign::manifest_digest(&files)
    }

    /// Checks the manifest and returns what to ask for (possibly nothing).
    pub fn on_sync(&mut self, m: LibSync, server_key: &str) -> Result<LibNeed, String> {
        if !sign::verify(server_key, &m.digest, &m.signature) || sign::manifest_digest(&m.files) != m.digest {
            return Err("bad manifest signature".into());
        }
        if let Some(bad) = m.files.iter().find(|f| !safe_rel(&f.path)) {
            return Err(format!("unsafe path {}", bad.path));
        }
        let local = self.local();
        let paths = m.files.iter().filter(|f| local.get(&f.path) != Some(&f.sha256)).map(|f| f.path.clone()).collect();
        let need = LibNeed { digest: m.digest.clone(), paths };
        self.pending = Some(m);
        Ok(need)
    }

    /// True when `files` answer the manifest that is pending now. Files for an older manifest
    /// arrive when vserv sends a newer manifest before the previous fetch finished; they are
    /// dropped without a report, since the newer manifest asks for its own files.
    pub fn is_current(&self, files: &LibFiles) -> bool {
        self.pending.as_ref().is_some_and(|m| m.digest == files.digest)
    }

    /// Writes received files (only those in the pending manifest, with matching hashes), removes
    /// files not in the manifest, and reports the resulting digest.
    pub fn apply(&mut self, files: Option<LibFiles>) -> LibSynced {
        let Some(m) = self.pending.take() else {
            return LibSynced { digest: self.digest(), ok: false, error: "no pending manifest".into() };
        };
        let want: HashMap<&str, &str> = m.files.iter().map(|f| (f.path.as_str(), f.sha256.as_str())).collect();
        if let Some(files) = files {
            if files.digest != m.digest {
                return LibSynced { digest: self.digest(), ok: false, error: "files for another manifest".into() };
            }
            for f in files.files {
                if want.get(f.path.as_str()) != Some(&sign::sha256_hex(f.content.as_bytes()).as_str()) {
                    return LibSynced {
                        digest: self.digest(),
                        ok: false,
                        error: format!("hash mismatch for {}", f.path),
                    };
                }
                let dest = self.dir.join(&f.path);
                if let Err(e) = write_atomic(&dest, f.content.as_bytes()) {
                    return LibSynced { digest: self.digest(), ok: false, error: format!("{}: {e}", f.path) };
                }
            }
        }
        for path in self.local().keys() {
            if !want.contains_key(path.as_str()) {
                let _ = std::fs::remove_file(self.dir.join(path));
            }
        }
        let digest = self.digest();
        let ok = digest == m.digest;
        LibSynced { error: if ok { String::new() } else { "lib differs from manifest after sync".into() }, digest, ok }
    }

    /// Reads and verifies every expected file in a single pass, returning `(import_name, content)`.
    pub fn load_expected(&self, expect: &[LibFile]) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::with_capacity(expect.len());
        for f in expect {
            if !safe_rel(&f.path) {
                return Err(format!("unsafe path {}", f.path));
            }
            let Ok(text) = std::fs::read_to_string(self.dir.join(&f.path)) else {
                return Err(format!("{} is missing (expected {})", f.path, f.sha256));
            };
            let actual = sign::sha256_hex(text.as_bytes());
            if actual != f.sha256 {
                return Err(format!("{}: expected {}, found {}", f.path, f.sha256, actual));
            }
            let import = f.path.trim_end_matches(".yaml").rsplit('/').next().unwrap_or("").to_string();
            out.push((import, text));
        }
        Ok(out)
    }
}

fn walk(root: &Path, dir: &Path, out: &mut HashMap<String, String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk(root, &p, out);
        } else if ft.is_file() && p.extension().is_some_and(|x| x == "yaml") {
            if let (Ok(rel), Ok(data)) = (p.strip_prefix(root), std::fs::read(&p)) {
                let rel = rel.to_string_lossy().replace('\\', "/");
                out.insert(rel, sign::sha256_hex(&data));
            }
        }
    }
}

fn write_atomic(dest: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(d) = dest.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    if let Err(e) = std::fs::write(&tmp, data) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use virca_proto::msg::LibContent;

    #[test]
    fn sync_writes_needed_files_and_removes_extras() {
        let dir = std::env::temp_dir().join(format!("vgent-lib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("old.yaml"), "x: 1").unwrap();
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let pk = sign::public_hex(&key);
        let content = "f:\n  type: shell\n";
        let files = vec![LibFile { path: "disk.yaml".into(), sha256: sign::sha256_hex(content.as_bytes()) }];
        let digest = sign::manifest_digest(&files);
        let mut lib = Lib::new(dir.clone());
        let bad = LibSync { files: files.clone(), digest: digest.clone(), signature: "00".into() };
        assert!(lib.on_sync(bad, &pk).is_err());
        let m = LibSync { files, digest: digest.clone(), signature: sign::sign(&key, &digest) };
        let need = lib.on_sync(m, &pk).unwrap();
        assert_eq!(need.paths, vec!["disk.yaml".to_string()]);
        let r = lib.apply(Some(LibFiles {
            digest: digest.clone(),
            files: vec![LibContent { path: "disk.yaml".into(), content: content.into() }],
        }));
        assert!(r.ok, "{}", r.error);
        assert_eq!(r.digest, digest);
        assert!(!dir.join("old.yaml").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_for_a_superseded_manifest_are_not_current() {
        let dir = std::env::temp_dir().join(format!("vgent-lib-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = SigningKey::from_bytes(&[4u8; 32]);
        let pk = sign::public_hex(&key);
        let manifest = |names: &[&str]| {
            let files: Vec<LibFile> = names
                .iter()
                .map(|n| LibFile { path: format!("{n}.yaml"), sha256: sign::sha256_hex(n.as_bytes()) })
                .collect();
            let digest = sign::manifest_digest(&files);
            LibSync { signature: sign::sign(&key, &digest), digest, files }
        };
        let content = |names: &[&str], digest: &str| LibFiles {
            digest: digest.into(),
            files: names.iter().map(|n| LibContent { path: format!("{n}.yaml"), content: (*n).into() }).collect(),
        };
        let mut lib = Lib::new(dir.clone());
        let first = manifest(&["a"]);
        let first_digest = first.digest.clone();
        lib.on_sync(first, &pk).unwrap();
        let second = manifest(&["a", "b"]);
        let second_digest = second.digest.clone();
        lib.on_sync(second, &pk).unwrap();
        let stale = content(&["a"], &first_digest);
        assert!(!lib.is_current(&stale));
        let fresh = content(&["a", "b"], &second_digest);
        assert!(lib.is_current(&fresh));
        let r = lib.apply(Some(fresh));
        assert!(r.ok, "{}", r.error);
        assert_eq!(r.digest, second_digest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_escaping_paths() {
        assert!(!safe_rel("../x.yaml"));
        assert!(!safe_rel("/etc/x.yaml"));
        assert!(!safe_rel("a/./b.yaml"));
        assert!(!safe_rel("a.sh"));
        assert!(safe_rel("os/disk.yaml"));
    }
}
