// SPDX-License-Identifier: AGPL-3.0-only

//! The VIRCA library, embedded at build time from `library/`:
//! - `base.yaml`: what every host needs (OS, processes, disks, network). It is asked to be deployed to
//!   every action group when the group is created.
//! - `addons/<name>.yaml`: add-ons, one per piece of software or concern (nginx, postgresql, kafka,
//!   security, ...), with the clues that tell a host runs it, suggested tags, function files and
//!   ActionBooks. An action group is OS + business (order-api-linux); add-ons join any group.
//! - `functions/<domain>/<file>/<os>.yaml`: function files by what they do; the OS is a variant.
//! - `books/<name>.book`: ActionBooks, the same on every OS.
//! - `pages/<name>.page`: ActionPage report templates, saved as official pages when VSERV starts.
//!
//! Setup looks at a host, matches it against the add-ons, and adds the ones a person confirms to the
//! host's group: function files are asked to be deployed (a person decides), and books are saved once
//! their files are deployed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

mod files {
    include!(concat!(env!("OUT_DIR"), "/library_files.rs"));
}

pub const BASE: &str = "base";

/// How the AI names a host's group. Shared by match_library, list_library and the setup guide.
pub const GROUP_NAMING: &str = "An action group is OS + business: hosts that do the same work for the business \
on one OS, such as order-api-linux or billing-db-linux. Ask the person what the hosts do, and name the group from \
that plus the OS; never from software alone (not nginx-linux), since software comes as add-ons on any group. Reuse \
an existing group when the hosts do the same work.";

#[derive(Debug, Default, Deserialize)]
pub struct Detect {
    /// Process names (exact, case-insensitive).
    #[serde(default)]
    pub processes: Vec<String>,
    /// Substrings of a process command line.
    #[serde(default)]
    pub cmdline: Vec<String>,
    /// Installed package names (exact, case-insensitive; dpkg, rpm, apk, Homebrew).
    #[serde(default)]
    pub packages: Vec<String>,
}

impl Detect {
    fn is_empty(&self) -> bool {
        self.processes.is_empty() && self.cmdline.is_empty() && self.packages.is_empty()
    }
}

#[derive(Debug, Deserialize)]
pub struct Addon {
    pub name: String,
    pub title: String,
    /// What kind of server the software makes a host (web, db, ...); empty for a concern such as security.
    #[serde(default)]
    pub role: String,
    pub description: String,
    #[serde(default)]
    pub detect: Detect,
    /// Suggested group tags, such as role=web.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Function files deployed by default (read-only).
    #[serde(default)]
    pub functions: Vec<String>,
    /// Function files a person adds on purpose, usually ones that change the host.
    #[serde(default)]
    pub optional: Vec<String>,
    #[serde(default)]
    pub books: Vec<String>,
}

/// Everything in the library. A broken file is a build-time mistake; tests check it.
#[derive(Debug, Default)]
pub struct Library {
    /// What every group gets when it is created.
    pub base: Option<Addon>,
    /// Add-ons: function files added to any existing action group (nginx, postgresql, security, ...).
    pub addons: Vec<Addon>,
    /// (file name, os) -> content
    pub files: BTreeMap<(String, String), String>,
    /// file name -> domain (os, web, database, ...)
    pub domains: BTreeMap<String, String>,
    /// book name -> content
    pub books: BTreeMap<String, String>,
    /// ActionPage report templates: page name -> content (installed as official pages at start)
    pub pages: BTreeMap<String, String>,
}

impl Library {
    pub fn load() -> &'static Self {
        static LIB: std::sync::OnceLock<Library> = std::sync::OnceLock::new();
        LIB.get_or_init(Self::build)
    }

    fn build() -> Self {
        let mut lib = Library::default();
        for (path, content) in files::FILES {
            let parts: Vec<&str> = path.split('/').collect();
            match parts.as_slice() {
                ["base.yaml"] => lib.base = serde_yaml::from_str::<Addon>(content).ok(),
                ["addons", f] if f.ends_with(".yaml") => {
                    if let Ok(t) = serde_yaml::from_str::<Addon>(content) {
                        lib.addons.push(t);
                    }
                }
                ["functions", domain, file, os] if os.ends_with(".yaml") => {
                    let os = os.trim_end_matches(".yaml");
                    lib.files.insert((file.to_string(), os.to_string()), content.to_string());
                    lib.domains.insert(file.to_string(), domain.to_string());
                }
                ["books", f] if f.ends_with(".book") => {
                    lib.books.insert(f.trim_end_matches(".book").to_string(), content.to_string());
                }
                ["pages", f] if f.ends_with(".page") => {
                    lib.pages.insert(f.trim_end_matches(".page").to_string(), content.to_string());
                }
                _ => {}
            }
        }
        lib.addons.sort_by(|a, b| a.name.cmp(&b.name));
        lib
    }

    /// An add-on by name; `base` too, to add base's optional files later.
    pub fn addon(&self, name: &str) -> Option<&Addon> {
        self.addons.iter().chain(&self.base).find(|t| t.name == name)
    }

    pub fn has(&self, file: &str, os: &str) -> bool {
        self.files.contains_key(&(file.to_string(), os.to_string()))
    }

    /// OSes an add-on supports: those where at least one of its default files exists.
    pub fn oses(&self, t: &Addon) -> BTreeSet<&'static str> {
        crate::content::OSES.iter().copied().filter(|os| t.functions.iter().any(|f| self.has(f, os))).collect()
    }

    fn summary(&self, t: &Addon, os: &str) -> Value {
        let avail = |names: &[String]| -> Vec<Value> {
            names
                .iter()
                .filter(|f| os.is_empty() || self.has(f, os))
                .map(|f| json!({"file": f, "domain": self.domains.get(f.as_str())}))
                .collect()
        };
        json!({
            "addon": t.name, "title": t.title, "role": t.role, "description": t.description,
            "os": self.oses(t), "tags": t.tags, "functions": avail(&t.functions), "optional": avail(&t.optional),
            "books": t.books,
            "clues": {"processes": t.detect.processes, "cmdline": t.detect.cmdline, "packages": t.detect.packages},
        })
    }
}

pub fn list(p: &Principal, os: &str) -> ApiResult<Value> {
    p.need("view")?;
    let lib = Library::load();
    let addons: Vec<Value> =
        lib.addons.iter().filter(|t| os.is_empty() || lib.oses(t).contains(os)).map(|t| lib.summary(t, os)).collect();
    Ok(
        json!({"base": lib.base.as_ref().map(|t| lib.summary(t, os)), "addons": addons, "next": NEXT_LIST, "naming": GROUP_NAMING}),
    )
}

const NEXT_LIST: &str = "An action group is OS + business (see naming); create it with create_action_group, which \
asks to deploy base (OS, processes, disks, network) to it. Add-ons are software or concerns added to any group: \
match_library(host) tells which ones a host runs; install_library(addon, group) asks to deploy an add-on's function \
files to the group; a person decides each deploy request; then call install_library again to save its ActionBooks. \
A group whose hosts run several pieces of software gets several add-ons. Some add-ons, such as security, are never \
matched from processes: add them on purpose.";

/// What a host shows, for matching: process names, command lines and package names (lower case).
#[derive(Debug, Default)]
pub struct Seen {
    pub processes: BTreeSet<String>,
    pub cmdlines: Vec<String>,
    pub packages: BTreeSet<String>,
}

impl Seen {
    pub fn from_inspections(procs: &Value, pkgs: &Value) -> Self {
        let mut s = Seen::default();
        for r in procs.as_array().into_iter().flatten() {
            if let Some(n) = r["name"].as_str() {
                s.processes.insert(n.to_lowercase());
            }
            if let Some(c) = r["cmd"].as_str() {
                s.cmdlines.push(c.to_string());
            }
        }
        for r in pkgs.as_array().into_iter().flatten() {
            if let Some(n) = r["name"].as_str() {
                s.packages.insert(n.to_lowercase());
            }
        }
        s
    }
}

/// Add-ons whose clues the host shows, strongest first. Running processes weigh more than installed
/// packages; add-ons without clues (security) are never matched.
pub fn score(lib: &Library, os: &str, seen: &Seen) -> Vec<Value> {
    let mut out: Vec<(i64, Value)> = Vec::new();
    for t in lib.addons.iter().filter(|t| lib.oses(t).contains(os)) {
        let d = &t.detect;
        let procs: Vec<&String> = d.processes.iter().filter(|x| seen.processes.contains(&x.to_lowercase())).collect();
        let cmds: Vec<&String> =
            d.cmdline.iter().filter(|x| seen.cmdlines.iter().any(|c| c.contains(x.as_str()))).collect();
        let pkgs: Vec<&String> = d.packages.iter().filter(|x| seen.packages.contains(&x.to_lowercase())).collect();
        let points = 3 * (procs.len() + cmds.len()) as i64 + pkgs.len() as i64;
        if d.is_empty() || points == 0 {
            continue;
        }
        let confidence = if !procs.is_empty() || !cmds.is_empty() { "running" } else { "installed" };
        out.push((
            points,
            json!({
                "addon": t.name, "title": t.title, "role": t.role, "confidence": confidence, "tags": t.tags,
                "evidence": {"processes": procs, "cmdline": cmds, "packages": pkgs},
            }),
        ));
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.0));
    out.into_iter().map(|x| x.1).collect()
}

/// Inspects a host (processes, packages) and returns the add-ons it matches.
pub async fn match_host(s: &State, p: &Principal, host: &str) -> ApiResult<Value> {
    p.need("host.inspect")?;
    let h = crate::exec::resolve_host(s, host)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no host {host}")))?;
    let procs = crate::inspect::inspect(s, p, host, "process.list", json!({"limit": 5000})).await?;
    let pkgs = crate::inspect::inspect(s, p, host, "package.list", json!({"limit": 5000})).await.ok();
    let pkg_data = pkgs.as_ref().map(|v| v["result"]["data"].clone()).unwrap_or(Value::Null);
    let seen = Seen::from_inspections(&procs["result"]["data"], &pkg_data);
    let os = crate::content::fn_os(&h.os_type).to_string();
    let matches = score(Library::load(), &os, &seen);
    Ok(json!({
        "host": {"vid": h.virca_id, "hostname": h.hostname, "group": h.action_group, "os": os},
        "seen": {"processes": seen.processes.len(), "packages": seen.packages.len(),
                 "package_list": if pkgs.is_some() { "ok" } else { "not available on this host" }},
        "matches": matches,
        "next": "Tell the person what this host looks like (for example: a PostgreSQL DB server with Apache in front) \
                 and ask what it does for the business. Agree on its action group (see naming): an existing one for the \
                 same work, or a new one made with create_action_group (base comes with it); move the host there with \
                 set_host_config. Then install_library(addon, group) for each add-on the person picked.",
        "naming": GROUP_NAMING,
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct InstallBody {
    /// The add-on to add, or base (for its optional files).
    #[serde(default)]
    pub addon: String,
    /// The existing action group to add it to.
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub purpose: String,
    /// Also deploy the add-on's optional files (usually ones that change the host).
    #[serde(default)]
    pub optional: bool,
}

/// Creates an action group and asks to deploy base to it, when the creator may write functions.
pub fn create_group(s: &Arc<State>, p: &Principal, b: &crate::groups::GroupBody) -> ApiResult<Value> {
    let mut g = crate::groups::create(s, p, b)?;
    g["base"] = if p.need("function.write").is_ok() {
        install(s, p, &InstallBody { addon: BASE.into(), group: b.name.clone(), ..Default::default() })
            .unwrap_or_else(|e| json!({"error": e.1}))
    } else {
        json!({"state": "not requested: needs function.write; someone who has it calls install_library(base, group)"})
    };
    Ok(g)
}

/// Adds an add-on to a group, as far as rules allow now. Safe to call again: it only does what is
/// still missing and reports where each item stands.
pub fn install(s: &Arc<State>, p: &Principal, b: &InstallBody) -> ApiResult<Value> {
    p.need("function.write")?;
    let lib = Library::load();
    let t = lib.addon(b.addon.trim()).ok_or_else(|| {
        let names: Vec<&str> = lib.base.iter().chain(&lib.addons).map(|x| x.name.as_str()).collect();
        err(StatusCode::NOT_FOUND, format!("no add-on {}; choose from: {}", b.addon, names.join(", ")))
    })?;
    let group_name = b.group.trim();
    if group_name.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "give the action group to add it to"));
    }
    let mut group_state = "existing";
    let g = match s.store.group(group_name)? {
        // The group gains the add-on's suggested tags it lacks (role=web on a group that also runs a DB).
        Some(g) if t.tags.iter().any(|x| !g.tags.contains(x)) => {
            let mut tags = g.tags.clone();
            tags.extend(t.tags.iter().filter(|x| !g.tags.contains(x)).cloned());
            let body = crate::groups::GroupBody {
                name: g.name.clone(),
                os: String::new(),
                description: g.description.clone(),
                tags,
            };
            crate::groups::update(s, p, &g.name, &body)?;
            group_state = "existing; add-on tags added";
            s.store.group(group_name)?.ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "group vanished"))?
        }
        Some(g) => g,
        None => {
            return Err(err(
                StatusCode::NOT_FOUND,
                format!(
                    "no action group {group_name}; create it first with create_action_group (OS + business, which asks to deploy base)"
                ),
            ))
        }
    };

    let mut wanted: Vec<&String> = Vec::new();
    let extra = if b.optional { &t.optional[..] } else { &[][..] };
    for f in t.functions.iter().chain(extra) {
        if !wanted.contains(&f) {
            wanted.push(f);
        }
    }
    let skipped: Vec<&String> = wanted.iter().copied().filter(|f| !lib.has(f, &g.os)).collect();
    let files: Vec<(&String, &String)> =
        wanted.iter().filter_map(|f| lib.files.get(&((*f).clone(), g.os.clone())).map(|c| (*f, c))).collect();
    if files.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("add-on {} has no function files for {} (group {})", t.name, g.os, g.name),
        ));
    }

    let purpose = if b.purpose.trim().is_empty() {
        format!("VIRCA library add-on {}: {}", t.name, t.title)
    } else {
        b.purpose.trim().to_string()
    };
    let who = p.who();
    // Requests made by this call share a bundle, so a person can decide them together.
    let bundle = format!("library:{}:{}:{}", t.name, g.name, virca_proto::now_ms());
    let deployments = s.store.deployments(Some(&g.name), Some(&g.os))?;
    let open: Vec<_> = s.store.deploy_requests()?.into_iter().filter(|d| d.status == "pending").collect();
    let mut items = Vec::new();
    let mut all_deployed = true;
    // The bundle to decide: this call's, or the one an earlier call made for requests still waiting.
    let mut bundle_out: Option<String> = None;
    for (name, content) in files {
        let os = &g.os;
        let sha = virca_proto::sign::sha256_hex(content.as_bytes());
        let latest = s.store.function_file(name, os, None)?;
        let version = match latest.filter(|f| f.sha256 == sha) {
            Some(f) => f.version,
            None => {
                let note = format!("VIRCA library add-on {}", t.name);
                crate::content::save_function_file(s, name, os, content, &note, &who)
                    .map_err(|m| err(StatusCode::BAD_REQUEST, format!("{os}/{name}: {m}")))?
                    .version
            }
        };
        let deployed = deployments.iter().find(|d| &d.name == name).map(|d| d.version).unwrap_or(0);
        if deployed == version {
            items.push(json!({"function_file": name, "version": version, "state": "deployed"}));
            continue;
        }
        all_deployed = false;
        if let Some(d) =
            open.iter().find(|d| &d.name == name && &d.os == os && d.action_group == g.name && d.version == version)
        {
            if bundle_out.is_none() && !d.bundle.is_empty() {
                bundle_out = Some(d.bundle.clone());
            }
            items.push(json!({"function_file": name, "version": version, "state": "waiting for a decision",
                              "request_id": d.id, "assignees": d.assignees}));
            continue;
        }
        let r = crate::requests::request_deploy(
            s,
            p,
            &crate::requests::NewDeployRequest {
                name: name.clone(),
                os: os.clone(),
                version,
                base_version: deployed,
                action_group: g.name.clone(),
                purpose: purpose.clone(),
                bundle: bundle.clone(),
                ..Default::default()
            },
        )?;
        bundle_out = Some(bundle.clone());
        items.push(json!({"function_file": name, "version": version, "state": "deploy requested",
                          "request_id": r["id"], "assignees": r["assignees"]}));
    }

    // A book is saved only when the group has (or gets now) every file it imports: base, this call's
    // files, or files already deployed. A book that needs optional files waits for optional: true.
    let have: BTreeSet<String> = s
        .store
        .deployments(Some(&g.name), Some(&g.os))?
        .into_iter()
        .map(|d| d.name)
        .chain(lib.base.iter().flat_map(|x| x.functions.iter().cloned()))
        .chain(wanted.iter().map(|f| (*f).clone()))
        .collect();
    let imports_of = |name: &str| -> Vec<String> {
        lib.books.get(name).and_then(|c| actionbook::parse(c).ok()).map(|sc| sc.imports()).unwrap_or_default()
    };
    let mut books = Vec::new();
    let book_names: Vec<&String> = t
        .books
        .iter()
        .filter(|name| imports_of(name).iter().all(|imp| lib.has(imp, &g.os)))
        .filter(|name| {
            let missing: Vec<String> = imports_of(name).into_iter().filter(|imp| !have.contains(imp)).collect();
            if !missing.is_empty() {
                books.push(json!({"actionbook": name, "state": "needs optional files: call again with optional: true",
                                  "missing": missing}));
            }
            missing.is_empty()
        })
        .collect();
    for name in &book_names {
        let Some(content) = lib.books.get(name.as_str()) else { continue };
        if !all_deployed {
            books.push(json!({"actionbook": name, "state": "waits until its function files are deployed"}));
            continue;
        }
        let sha = virca_proto::sign::sha256_hex(content.as_bytes());
        let latest = s.store.book("book", name, None)?;
        if latest.as_ref().is_some_and(|b| b.sha256 == sha) {
            books.push(json!({"actionbook": name, "version": latest.map(|b| b.version), "state": "saved"}));
            continue;
        }
        p.need("book.write")?;
        let saved = crate::content::save_script(s, "book", name, content, &who)
            .map_err(|m| err(StatusCode::BAD_REQUEST, format!("{name}: {m}")))?;
        crate::notify::book_saved(s, "book", name, saved.version, &who);
        books.push(json!({"actionbook": name, "version": saved.version, "state": "saved", "valid": saved.check.valid,
                          "errors": saved.check.errors}));
    }
    s.store.audit(&who, "library.install", &t.name, &g.name, virca_proto::now_ms());
    let first_book =
        t.books.iter().find(|b| book_names.contains(b)).or_else(|| book_names.first().copied()).map(|b| b.as_str());
    let next = if !all_deployed {
        "Waiting for people: each deploy request is decided in the Web UI. Then call install_library again to save the ActionBooks.".into()
    } else if let Some(fb) = first_book {
        format!(
            "Ready: run an ActionBook on group {} with execute (for example {fb}). A first run on a new target may need a person's approval.",
            g.name
        )
    } else {
        format!("Ready: function files are deployed to group {}; write or run an ActionBook for it.", g.name)
    };
    let optional_left: Vec<&String> =
        if b.optional { Vec::new() } else { t.optional.iter().filter(|f| lib.has(f, &g.os)).collect() };
    Ok(json!({
        "addon": t.name, "group": {"name": g.name, "os": g.os, "state": group_state, "tags": g.tags},
        "bundle": bundle_out, "function_files": items, "not_for_this_os": skipped,
        "optional_not_deployed": optional_left, "actionbooks": books, "next": next,
        "person": crate::requests::DEPLOY_PERSON_STEP,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_and_every_addon_parse_and_their_files_are_valid() {
        let lib = Library::load();
        assert_eq!(lib.base.as_ref().map(|b| b.name.as_str()), Some(BASE), "base.yaml did not parse");
        let names: Vec<&str> = lib.addons.iter().map(|t| t.name.as_str()).collect();
        for want in ["nginx", "apache", "tomcat", "jvm", "mysql", "postgresql", "redis", "kafka", "security"] {
            assert!(names.contains(&want), "add-on {want} missing: {names:?}");
        }
        let addon_count = files::FILES.iter().filter(|f| f.0.starts_with("addons/")).count();
        assert_eq!(addon_count, lib.addons.len(), "an add-on did not parse");
        // Every function file is valid and declares severity; a function name lives in one file only,
        // so add-ons never clash in a group.
        let mut fn_owner: BTreeMap<String, String> = BTreeMap::new();
        let mut changes: BTreeSet<String> = BTreeSet::new();
        for ((name, os), content) in &lib.files {
            let c = crate::content::check_function_file(name, content);
            assert!(c.valid, "{os}/{name}: {:?}", c.errors);
            assert!(c.warnings.iter().all(|w| !w.contains("no severity")), "{os}/{name}: {:?}", c.warnings);
            // Above normal: files that change the host (_change), or scans whose severity grows with the
            // load they put on the host (_scan, vuln_scan). Nothing else may be above normal.
            if c.severity != "normal" {
                assert!(
                    name.ends_with("_change") || name.ends_with("_scan"),
                    "{os}/{name}: severity {} needs a _change (changes the host) or _scan (heavy read) file name",
                    c.severity
                );
                changes.insert(name.clone());
            }
            for f in c
                .functions
                .unwrap_or_default()
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item["name"].as_str())
            {
                let owner = fn_owner.entry(f.to_string()).or_insert_with(|| name.clone());
                assert_eq!(owner, name, "function {f} is in {owner} and {name}");
            }
            assert!(
                !content.contains("VIRCA_HOME") && !content.contains("vact"),
                "{os}/{name}: retired identifier (VIRCA_HOME or vact); use VGENT_HOME / vgent"
            );
            if name == "process_change" {
                let mut cat = actionbook::FunctionCatalog::new();
                cat.add_file(name, content).unwrap();
                for f in cat.functions() {
                    assert!(
                        f.command.contains("vgent") && f.command.contains("vserv"),
                        "{os}/process_change:{}: must guard both vgent and vserv from termination",
                        f.name
                    );
                }
            }
        }
        assert!(
            fn_owner.len() > 100,
            "uniqueness check saw only {} functions (check c.functions JSON shape)",
            fn_owner.len()
        );
        for t in lib.base.iter().chain(&lib.addons) {
            assert!(!lib.oses(t).is_empty(), "{}: no files for any OS", t.name);
            for f in &t.functions {
                assert!(lib.files.keys().any(|k| &k.0 == f), "{}: no function file {f}", t.name);
                // Default files never change the host; a guarded scan may be a default file, its runs
                // still go through approval by severity.
                assert!(!f.ends_with("_change"), "{}: default file {f} changes the host", t.name);
                assert!(
                    !changes.contains(f) || f.ends_with("_scan"),
                    "{}: default file {f} must be normal or a scan",
                    t.name
                );
            }
            for f in &t.optional {
                assert!(lib.files.keys().any(|k| &k.0 == f), "{}: no optional file {f}", t.name);
            }
            for b in &t.books {
                assert!(lib.books.contains_key(b), "{}: no book {b}", t.name);
            }
            // A group always has base, so an add-on's books may call base's functions.
            let base = lib.base.as_ref().filter(|_| t.name != BASE);
            for os in lib.oses(t) {
                let cat_files: Vec<(String, String)> = base
                    .into_iter()
                    .chain([t])
                    .flat_map(|x| x.functions.iter().chain(x.optional.iter()))
                    .filter_map(|f| lib.files.get(&(f.clone(), os.to_string())).map(|c| (f.clone(), c.clone())))
                    .collect();
                let cat = actionbook::FunctionCatalog::from_files(cat_files);
                for b in &t.books {
                    let src = &lib.books[b];
                    let sc = actionbook::parse(src).unwrap();
                    if sc.imports().iter().all(|imp| lib.has(imp, os)) {
                        let diags = actionbook::validate(&sc, &cat, actionbook::Mode::Book);
                        assert!(
                            diags.iter().all(|d| d.severity != actionbook::DiagLevel::Error),
                            "add-on {} book {b} on {os}: {diags:?}",
                            t.name
                        );
                    }
                }
            }
        }
        for (name, content) in &lib.books {
            let parsed = actionbook::parse(content);
            assert!(parsed.is_ok(), "{name}: {:?}", parsed.err());
            let h = parsed.unwrap();
            // No @name: the name is the one the book is saved under.
            assert!(h.header().tag("name").is_none(), "{name}: no @name header");
            assert!(h.header().description.as_deref().is_some_and(|d| !d.is_empty()), "{name}: description");
        }
        // Pages are named by what they are saved as, too.
        for (name, content) in &lib.pages {
            assert!(!content.contains("@name"), "{name}: no @name in a library page");
        }
    }

    fn seen(procs: &[&str], cmds: &[&str], pkgs: &[&str]) -> Seen {
        Seen {
            processes: procs.iter().map(|x| x.to_string()).collect(),
            cmdlines: cmds.iter().map(|x| x.to_string()).collect(),
            packages: pkgs.iter().map(|x| x.to_string()).collect(),
        }
    }

    #[test]
    fn matching_ranks_running_over_installed() {
        let lib = Library::load();
        let m = score(
            lib,
            "linux",
            &seen(&["nginx", "java"], &["java -cp x kafka.Kafka config/server.properties"], &["mysql-server"]),
        );
        let order: Vec<&str> = m.iter().map(|x| x["addon"].as_str().unwrap()).collect();
        let pos = |n: &str| order.iter().position(|x| *x == n).unwrap();
        assert!(pos("nginx") < pos("mysql") && pos("kafka") < pos("mysql"), "{order:?}");
        assert_eq!(m[pos("mysql")]["confidence"], "installed");
        assert_eq!(m[pos("kafka")]["confidence"], "running");
        assert!(!order.contains(&BASE) && !order.contains(&"redis") && !order.contains(&"security"), "{order:?}");
    }

    // ---- library/ on disk == what vserv embeds ---------------------------------------------------

    fn library_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../library")
    }

    /// Files under `root` whose name ends in one of `exts`, keyed by `/`-separated path relative to
    /// `root`, read on their own (not through build.rs). Symlinks, names that are not UTF-8 and, when
    /// `flat`, subdirectories are errors.
    fn read_disk(root: &std::path::Path, exts: &[&str], flat: bool) -> Result<BTreeMap<String, Vec<u8>>, String> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            exts: &[&str],
            flat: bool,
            out: &mut BTreeMap<String, Vec<u8>>,
        ) -> Result<(), String> {
            let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            for entry in rd {
                let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
                let path = entry.path();
                let ft = entry.file_type().map_err(|e| format!("{}: {e}", path.display()))?;
                let rel = path.strip_prefix(root).unwrap();
                let rel =
                    rel.to_str().ok_or_else(|| format!("{}: name is not UTF-8", path.display()))?.replace('\\', "/");
                if ft.is_symlink() {
                    return Err(format!("{rel}: symlinks are not supported"));
                } else if ft.is_dir() {
                    if flat {
                        return Err(format!("{rel}: subdirectories are not supported here"));
                    }
                    walk(root, &path, exts, flat, out)?;
                } else if exts.iter().any(|e| rel.ends_with(&format!(".{e}"))) {
                    let bytes = std::fs::read(&path).map_err(|e| format!("{rel}: {e}"))?;
                    if out.insert(rel.clone(), bytes).is_some() {
                        return Err(format!("{rel}: read twice"));
                    }
                }
            }
            Ok(())
        }
        let mut out = BTreeMap::new();
        walk(root, root, exts, flat, &mut out)?;
        if out.is_empty() {
            return Err(format!("{}: no files", root.display()));
        }
        Ok(out)
    }

    /// Differences between files on disk and the embedded `(path, content)` pairs.
    fn embedded_problems(label: &str, disk: &BTreeMap<String, Vec<u8>>, embedded: &[(&str, &str)]) -> Vec<String> {
        let mut out = Vec::new();
        let mut emb: BTreeMap<&str, &str> = BTreeMap::new();
        for (path, content) in embedded {
            if emb.insert(path, content).is_some() {
                out.push(format!("{label}: {path} is embedded twice"));
            }
        }
        if disk.is_empty() || emb.is_empty() {
            out.push(format!("{label}: {} files on disk, {} embedded", disk.len(), emb.len()));
        }
        for (path, bytes) in disk {
            match emb.get(path.as_str()) {
                None => out.push(format!("{label}: {path} is on disk but not embedded")),
                Some(c) if c.as_bytes() != bytes.as_slice() => {
                    out.push(format!("{label}: {path} differs from its embedded copy"))
                }
                Some(_) => {}
            }
        }
        for path in emb.keys().filter(|p| !disk.contains_key(**p)) {
            out.push(format!("{label}: {path} is embedded but not on disk"));
        }
        out
    }

    /// Paths `Library::build` would skip or overwrite: unknown shapes, unsupported OS variants, and a
    /// function file living in two domains.
    fn shape_problems(files: &[(&str, &str)]) -> Vec<String> {
        let name_ok = |n: &str, ext: &str| n.strip_suffix(ext).is_some_and(|b| !b.is_empty() && !b.starts_with('.'));
        let mut out = Vec::new();
        let mut domain_of: BTreeMap<&str, &str> = BTreeMap::new();
        let mut file_os: BTreeSet<(&str, &str)> = BTreeSet::new();
        for (path, _) in files {
            let parts: Vec<&str> = path.split('/').collect();
            match parts.as_slice() {
                ["base.yaml"] => {}
                ["addons" | "adapters", f] if name_ok(f, ".yaml") => {}
                ["books", f] if name_ok(f, ".book") => {}
                ["pages", f] if name_ok(f, ".page") => {}
                ["functions", domain, file, os] if !domain.is_empty() && !file.is_empty() && name_ok(os, ".yaml") => {
                    let os = os.trim_end_matches(".yaml");
                    if !crate::content::OSES.contains(&os) {
                        out.push(format!("{path}: unsupported OS {os}"));
                    }
                    if let Some(d) = domain_of.insert(file, domain).filter(|d| d != domain) {
                        out.push(format!("{path}: function file {file} is also in domain {d}"));
                    }
                    if !file_os.insert((file, os)) {
                        out.push(format!("{path}: {file} for {os} is listed twice"));
                    }
                }
                _ => out.push(format!("{path}: not a library path vserv loads")),
            }
        }
        out
    }

    /// Adapter files keyed by adapter name: the file name without its one `.yaml`, so two files
    /// never share a name. A name that would still end in `.yaml`, or is empty or hidden, is an error.
    fn adapter_names(disk: BTreeMap<String, Vec<u8>>) -> Result<BTreeMap<String, Vec<u8>>, Vec<String>> {
        let mut out = BTreeMap::new();
        let mut problems = Vec::new();
        for (file, bytes) in disk {
            match file.strip_suffix(".yaml") {
                Some(name) if !name.is_empty() && !name.starts_with('.') && !name.ends_with(".yaml") => {
                    out.insert(name.to_string(), bytes);
                }
                _ => problems.push(format!("{file}: not an adapter file name")),
            }
        }
        if problems.is_empty() {
            Ok(out)
        } else {
            Err(problems)
        }
    }

    #[test]
    fn adapter_names_strip_one_suffix_and_refuse_the_rest() {
        let disk = |names: &[&str]| names.iter().map(|n| (n.to_string(), b"x".to_vec())).collect::<BTreeMap<_, _>>();
        assert_eq!(
            adapter_names(disk(&["generic.yaml", "a.b.yaml"])).unwrap().keys().collect::<Vec<_>>(),
            ["a.b", "generic"]
        );
        assert_eq!(
            adapter_names(disk(&["generic.yaml", "generic.yaml.yaml", ".yaml"])).unwrap_err(),
            vec![".yaml: not an adapter file name", "generic.yaml.yaml: not an adapter file name"]
        );
    }

    #[test]
    fn embedded_library_matches_disk_both_ways() {
        let disk = read_disk(&library_root(), &["yaml", "book", "page"], false).unwrap();
        assert_eq!(embedded_problems("library", &disk, files::FILES), Vec::<String>::new());
        assert_eq!(shape_problems(files::FILES), Vec::<String>::new());
        // Adapters are loaded by incidents, not by Library::build: compare them on their own.
        let adapters = adapter_names(read_disk(&library_root().join("adapters"), &["yaml"], true).unwrap()).unwrap();
        assert_eq!(
            embedded_problems("adapters", &adapters, crate::incidents::builtin_adapters_for_test()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn embedded_prompts_match_disk_both_ways() {
        let disk = read_disk(&library_root().join("prompts"), &["md"], true).unwrap();
        assert_eq!(
            embedded_problems("prompts", &disk, crate::ai::prompt_store::embedded_files_for_test()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn embedded_comparison_reports_each_difference() {
        let disk: BTreeMap<String, Vec<u8>> = [("a.yaml", "A"), ("b.yaml", "B")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
        assert!(embedded_problems("t", &disk, &[("a.yaml", "A"), ("b.yaml", "B")]).is_empty());
        assert_eq!(embedded_problems("t", &disk, &[("a.yaml", "A")]), vec!["t: b.yaml is on disk but not embedded"]);
        assert_eq!(
            embedded_problems("t", &disk, &[("a.yaml", "A"), ("b.yaml", "B"), ("c.yaml", "C")]),
            vec!["t: c.yaml is embedded but not on disk"]
        );
        assert_eq!(
            embedded_problems("t", &disk, &[("a.yaml", "A"), ("b.yaml", "B"), ("a.yaml", "A")]),
            vec!["t: a.yaml is embedded twice"]
        );
        assert_eq!(
            embedded_problems("t", &disk, &[("a.yaml", "B"), ("b.yaml", "A")]),
            vec!["t: a.yaml differs from its embedded copy", "t: b.yaml differs from its embedded copy"]
        );
        assert_eq!(embedded_problems("t", &BTreeMap::new(), &[]), vec!["t: 0 files on disk, 0 embedded"]);
        assert_eq!(
            shape_problems(&[
                ("functions/os/disk/linux.yaml", ""),
                ("functions/storage/disk/darwin.yaml", ""),
                ("functions/os/cpu/solaris.yaml", ""),
                ("functions/os/mem/linux.yaml", ""),
                ("functions/os/mem/linux.yaml", ""),
                ("books/x.flow", ""),
                ("functions/os/linux.yaml", ""),
            ]),
            vec![
                "functions/storage/disk/darwin.yaml: function file disk is also in domain os",
                "functions/os/cpu/solaris.yaml: unsupported OS solaris",
                "functions/os/mem/linux.yaml: mem for linux is listed twice",
                "books/x.flow: not a library path vserv loads",
                "functions/os/linux.yaml: not a library path vserv loads",
            ]
        );
    }

    // ---- shell commands in function files -----------------------------------------------------

    #[derive(Debug, Clone, PartialEq)]
    enum Tok {
        Word(String),
        /// `|`, `||`, `&&`, `;`, `&`, newline, `(`, `)`, `$(` and `` ` ``.
        Op(String),
        /// The `)` or `` ` `` that ends a command substitution.
        SubEnd,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Ctx {
        Sub,
        Paren,
        Tick,
        Dq,
    }

    /// Splits a shell command into words and operators, honouring quotes, escapes, comments and
    /// command substitution (also inside double quotes). Not a shell parser: enough to find what runs
    /// in command position.
    fn shell_tokens(src: &str) -> Vec<Tok> {
        let c: Vec<char> = src.chars().collect();
        let mut out = Vec::new();
        let mut word = String::new();
        let mut started = false;
        let mut stack: Vec<Ctx> = Vec::new();
        let flush = |word: &mut String, started: &mut bool, out: &mut Vec<Tok>| {
            if *started {
                out.push(Tok::Word(std::mem::take(word)));
                *started = false;
            }
        };
        let mut i = 0;
        while i < c.len() {
            let ch = c[i];
            let next = c.get(i + 1).copied();
            if stack.last() == Some(&Ctx::Dq) {
                match ch {
                    '"' => {
                        stack.pop();
                    }
                    '\\' if next.is_some_and(|n| "$`\"\\\n".contains(n)) => {
                        word.push(next.unwrap());
                        i += 1;
                    }
                    '$' if next == Some('(') => {
                        flush(&mut word, &mut started, &mut out);
                        out.push(Tok::Op("$(".into()));
                        stack.push(Ctx::Sub);
                        i += 1;
                    }
                    '`' => {
                        flush(&mut word, &mut started, &mut out);
                        out.push(Tok::Op("`".into()));
                        stack.push(Ctx::Tick);
                    }
                    _ => {
                        word.push(ch);
                        started = true;
                    }
                }
                i += 1;
                continue;
            }
            match ch {
                ' ' | '\t' => flush(&mut word, &mut started, &mut out),
                '#' if !started => {
                    while i + 1 < c.len() && c[i + 1] != '\n' {
                        i += 1;
                    }
                }
                '\'' => {
                    started = true;
                    i += 1;
                    while i < c.len() && c[i] != '\'' {
                        word.push(c[i]);
                        i += 1;
                    }
                }
                '"' => {
                    started = true;
                    stack.push(Ctx::Dq);
                }
                '\\' => {
                    if let Some(n) = next.filter(|n| *n != '\n') {
                        word.push(n);
                        started = true;
                    }
                    i += 1;
                }
                '&' if word.ends_with('>') || word.ends_with('<') || next == Some('>') => {
                    word.push(ch);
                    started = true;
                }
                '$' if next == Some('(') => {
                    flush(&mut word, &mut started, &mut out);
                    out.push(Tok::Op("$(".into()));
                    stack.push(Ctx::Sub);
                    i += 1;
                }
                '`' => {
                    flush(&mut word, &mut started, &mut out);
                    if stack.last() == Some(&Ctx::Tick) {
                        stack.pop();
                        out.push(Tok::SubEnd);
                    } else {
                        out.push(Tok::Op("`".into()));
                        stack.push(Ctx::Tick);
                    }
                }
                '(' => {
                    flush(&mut word, &mut started, &mut out);
                    out.push(Tok::Op("(".into()));
                    stack.push(Ctx::Paren);
                }
                ')' => {
                    flush(&mut word, &mut started, &mut out);
                    match stack.pop() {
                        Some(Ctx::Sub) => out.push(Tok::SubEnd),
                        _ => out.push(Tok::Op(")".into())),
                    }
                }
                '|' | '&' | ';' | '\n' => {
                    flush(&mut word, &mut started, &mut out);
                    let mut op = ch.to_string();
                    if ch != '\n' && (next == Some(ch) || (ch == '|' && next == Some('&'))) {
                        op.push(next.unwrap());
                        i += 1;
                    }
                    out.push(Tok::Op(op));
                }
                _ => {
                    word.push(ch);
                    started = true;
                }
            }
            i += 1;
        }
        flush(&mut word, &mut started, &mut out);
        out
    }

    /// Simple commands as word lists, each with whether it is piped into the next one.
    fn simple_commands(src: &str) -> Vec<(Vec<String>, bool)> {
        let mut out: Vec<(Vec<String>, bool)> = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        let mut after_sub = false;
        for t in shell_tokens(src) {
            match t {
                Tok::Word(w) => {
                    // A word right after `$(...)` belongs to the command around it, not a new one.
                    if !after_sub {
                        cur.push(w);
                    }
                }
                Tok::Op(op) => {
                    after_sub = false;
                    let piped = op == "|" || op == "|&";
                    if !cur.is_empty() || piped {
                        out.push((std::mem::take(&mut cur), piped));
                    }
                }
                Tok::SubEnd => {
                    if !cur.is_empty() {
                        out.push((std::mem::take(&mut cur), false));
                    }
                    after_sub = true;
                    continue;
                }
            }
        }
        if !cur.is_empty() {
            out.push((cur, false));
        }
        out
    }

    /// A command wrapper: its options that take an argument, its options after which it runs no
    /// command, and how many operands come before the command.
    struct Wrapper {
        short_args: &'static str,
        long_args: &'static [&'static str],
        no_run: &'static str,
        operands: usize,
    }

    fn wrapper(base: &str) -> Option<Wrapper> {
        let w = |short_args, long_args, no_run, operands| Some(Wrapper { short_args, long_args, no_run, operands });
        match base {
            "sudo" => w(
                "ugCDprtUTh",
                &[
                    "user",
                    "group",
                    "chdir",
                    "close-from",
                    "prompt",
                    "role",
                    "type",
                    "other-user",
                    "host",
                    "command-timeout",
                ],
                "lvVeK",
                0,
            ),
            "env" => w("uCS", &["unset", "chdir", "split-string"], "", 0),
            "nohup" => w("", &[], "", 0),
            "exec" => w("a", &[], "", 0),
            "command" => w("", &[], "vV", 0),
            "nice" => w("n", &["adjustment"], "", 0),
            "timeout" => w("sk", &["signal", "kill-after"], "", 1),
            "ionice" => w("cnpPu", &["class", "classdata", "pid", "pgid", "uid"], "pPu", 0),
            _ => None,
        }
    }

    /// A redirection word (`2>/dev/null`, `>>out`, `<in`, `2>&1`, `&>log`): Some(true) when its target
    /// is the next word (`2> /dev/null`).
    fn redirection(w: &str) -> Option<bool> {
        let rest = w.trim_start_matches(|c: char| c.is_ascii_digit());
        let rest = rest.strip_prefix('&').filter(|r| r.starts_with('>')).unwrap_or(rest);
        if !rest.starts_with(['<', '>']) {
            return None;
        }
        Some(rest.trim_start_matches(['<', '>', '&', '|']).is_empty())
    }

    /// The program a simple command runs (basename) and its arguments, past assignments, keywords
    /// and wrappers with their own options; `env -S` words count as part of the command. None when
    /// the command runs no program (`command -v ps`).
    fn command_at(words: &[String]) -> Option<(String, Vec<String>)> {
        const KEYWORDS: &[&str] = &["if", "then", "else", "elif", "do", "while", "until", "!", "{", "time"];
        let mut i = 0;
        while let Some(w) = words.get(i) {
            let assignment = w.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty()
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !k.starts_with(|c: char| c.is_ascii_digit())
            });
            if assignment || KEYWORDS.contains(&w.as_str()) {
                i += 1;
                continue;
            }
            if ["fi", "done", "esac", "}", "for", "case", "in"].contains(&w.as_str()) {
                return None;
            }
            if let Some(target_follows) = redirection(w) {
                i += if target_follows { 2 } else { 1 };
                continue;
            }
            let base = w.rsplit('/').next().unwrap_or(w).to_string();
            let Some(spec) = wrapper(&base) else {
                return Some((base, words[i + 1..].to_vec()));
            };
            i += 1;
            // The wrapper's options, up to `--` or the first word that is not one.
            while let Some(w) = words.get(i) {
                if w == "--" {
                    i += 1;
                    break;
                }
                if base == "env" && (w == "-" || w.contains('=') && !w.starts_with('-')) {
                    i += 1;
                    continue;
                }
                if !w.starts_with('-') || w == "-" {
                    break;
                }
                i += 1;
                if let Some(long) = w.strip_prefix("--") {
                    let (name, inline) = match long.split_once('=') {
                        Some((n, v)) => (n, Some(v.to_string())),
                        None => (long, None),
                    };
                    let takes = spec.long_args.contains(&name);
                    let arg =
                        if takes && inline.is_none() { words.get(i).cloned().inspect(|_| i += 1) } else { inline };
                    if ["pid", "pgid", "uid"].contains(&name) && base == "ionice" {
                        return None;
                    }
                    if name == "split-string" {
                        let mut rest: Vec<String> =
                            arg.unwrap_or_default().split_whitespace().map(String::from).collect();
                        rest.extend(words[i..].iter().cloned());
                        return command_at(&rest);
                    }
                    continue;
                }
                let flags: Vec<char> = w[1..].chars().collect();
                for (k, f) in flags.iter().enumerate() {
                    if spec.no_run.contains(*f) {
                        return None;
                    }
                    if spec.short_args.contains(*f) {
                        let rest: String = flags[k + 1..].iter().collect();
                        let arg = if rest.is_empty() {
                            words.get(i).cloned().inspect(|_| i += 1).unwrap_or_default()
                        } else {
                            rest
                        };
                        if *f == 'S' && base == "env" {
                            let mut rest: Vec<String> = arg.split_whitespace().map(String::from).collect();
                            rest.extend(words[i..].iter().cloned());
                            return command_at(&rest);
                        }
                        break;
                    }
                }
            }
            i += spec.operands;
        }
        None
    }

    /// The program a simple command runs (basename).
    fn program(words: &[String]) -> Option<String> {
        command_at(words).map(|(b, _)| b)
    }

    /// procps and iproute2 tools (plus legacy netstat) that minimal Linux images often lack.
    const PROCPS: &[&str] = &[
        "ps", "pgrep", "free", "uptime", "top", "vmstat", "pidof", "pkill", "pmap", "sysctl", "ss", "ip", "tc",
        "netstat",
    ];

    /// The procps/iproute2 tools a command runs, sorted, once per use.
    fn procps_tools(src: &str) -> Vec<String> {
        let mut v: Vec<String> = simple_commands(src)
            .iter()
            .filter_map(|(w, _)| program(w))
            .filter(|p| PROCPS.contains(&p.as_str()))
            .collect();
        v.sort();
        v
    }

    /// A grep, egrep or fgrep command line, read for what it searches.
    #[derive(Default)]
    struct Grep {
        patterns: Vec<String>,
        invert: bool,
        ere: bool,
        fixed: bool,
        word: bool,
        line: bool,
        icase: bool,
        /// Patterns also come from a file, so they are not all known.
        from_file: bool,
    }

    fn grep_of(words: &[String]) -> Option<Grep> {
        let (prog, args) = command_at(words)?;
        let mut g = Grep { ere: prog == "egrep", fixed: prog == "fgrep", ..Grep::default() };
        if !["grep", "egrep", "fgrep"].contains(&prog.as_str()) {
            return None;
        }
        let mut positional = Vec::new();
        let mut it = args.iter();
        let mut only_positional = false;
        while let Some(w) = it.next() {
            if only_positional || !w.starts_with('-') || w == "-" {
                positional.push(w.clone());
            } else if w == "--" {
                only_positional = true;
            } else if let Some(long) = w.strip_prefix("--") {
                match long.split_once('=') {
                    Some(("regexp", p)) => g.patterns.push(p.to_string()),
                    Some(("file", _)) => g.from_file = true,
                    None if long == "regexp" => g.patterns.extend(it.next().cloned()),
                    None if long == "file" => g.from_file = it.next().is_some(),
                    None if long == "invert-match" => g.invert = true,
                    None if long == "extended-regexp" || long == "perl-regexp" => g.ere = true,
                    None if long == "fixed-strings" => g.fixed = true,
                    None if long == "word-regexp" => g.word = true,
                    None if long == "line-regexp" => g.line = true,
                    None if long == "ignore-case" => g.icase = true,
                    _ => {}
                }
            } else {
                let flags: Vec<char> = w[1..].chars().collect();
                for (k, f) in flags.iter().enumerate() {
                    match f {
                        'v' => g.invert = true,
                        'E' | 'P' => g.ere = true,
                        'F' => g.fixed = true,
                        'w' => g.word = true,
                        'x' => g.line = true,
                        'i' | 'y' => g.icase = true,
                        'e' | 'f' | 'm' | 'A' | 'B' | 'C' | 'D' | 'd' => {
                            let rest: String = flags[k + 1..].iter().collect();
                            let arg = if rest.is_empty() { it.next().cloned().unwrap_or_default() } else { rest };
                            match f {
                                'e' => g.patterns.push(arg),
                                'f' => g.from_file = true,
                                _ => {}
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        if g.patterns.is_empty() && !g.from_file {
            g.patterns.extend(positional.into_iter().take(1));
        }
        Some(g)
    }

    /// A POSIX basic or extended regular expression as a `regex` crate pattern, or None for syntax
    /// this does not translate (back-references, collating elements).
    fn posix_regex(p: &str, ere: bool) -> Option<String> {
        let c: Vec<char> = p.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < c.len() {
            match c[i] {
                '[' => {
                    out.push('[');
                    let mut j = i + 1;
                    if c.get(j) == Some(&'^') {
                        out.push('^');
                        j += 1;
                    }
                    if c.get(j) == Some(&']') {
                        out.push_str("\\]");
                        j += 1;
                    }
                    while j < c.len() && c[j] != ']' {
                        if c[j] == '[' && c.get(j + 1) == Some(&':') {
                            let end = (j + 2..c.len().saturating_sub(1)).find(|&e| c[e] == ':' && c[e + 1] == ']')?;
                            out.extend(&c[j..=end + 1]);
                            j = end + 2;
                            continue;
                        }
                        if c[j] == '[' && matches!(c.get(j + 1), Some('.' | '=')) {
                            return None;
                        }
                        if "\\[&~".contains(c[j]) {
                            out.push('\\');
                        }
                        out.push(c[j]);
                        j += 1;
                    }
                    if j == c.len() {
                        return None;
                    }
                    out.push(']');
                    i = j + 1;
                    continue;
                }
                '\\' => {
                    let n = *c.get(i + 1)?;
                    match n {
                        '<' | '>' => out.push_str("\\b"),
                        'w' | 'W' | 's' | 'S' | 'b' | 'B' => {
                            out.push('\\');
                            out.push(n);
                        }
                        _ if n.is_ascii_alphanumeric() => return None,
                        '|' | '(' | ')' | '{' | '}' | '+' | '?' if !ere => out.push(n),
                        _ => out.push_str(&regex::escape(&n.to_string())),
                    }
                    i += 2;
                    continue;
                }
                ch @ ('|' | '(' | ')' | '{' | '}' | '+' | '?') if !ere => {
                    out.push('\\');
                    out.push(ch);
                }
                ch => out.push(ch),
            }
            i += 1;
        }
        Some(out)
    }

    /// A `ps` row of the grep process, and one of the process it searches for.
    const PS_GREP_ROW: &str = "svc 1234 0.0 0.0 1024 512 ? S 00:00 0:00 grep nginx";
    const PS_OTHER_ROW: &str = "svc 1200 0.0 0.1 2048 900 ? Ss 00:00 0:00 nginx: master process";

    /// Whether this grep drops the line of a grep process: an inverted search with a pattern that
    /// matches the grep process's `ps` row (`grep`, `[g]rep`), but not one that merely contains the
    /// letters (`pgrep`), is anchored to the whole line (`^[g]rep$`), or drops the searched process too.
    fn drops_grep_lines(g: &Grep) -> bool {
        g.invert
            && g.patterns.iter().any(|p| {
                let body = if g.fixed { Some(regex::escape(p)) } else { posix_regex(p, g.ere) };
                body.and_then(|b| {
                    let b = if g.word { format!(r"\b(?:{b})\b") } else { b };
                    let b = if g.line { format!("^(?:{b})$") } else { b };
                    regex::RegexBuilder::new(&b).case_insensitive(g.icase).build().ok()
                })
                .is_some_and(|r| r.is_match(PS_GREP_ROW) && !r.is_match(PS_OTHER_ROW))
            })
    }

    /// Whether a grep pattern cannot match its own command line: every alternative has a
    /// one-character class such as `[n]ginx`.
    fn self_safe_pattern(p: &str, ere: bool) -> bool {
        let alts: Vec<&str> = if ere { p.split('|').collect() } else { p.split("\\|").collect() };
        let bracketed = |a: &str| {
            let b: Vec<char> = a.chars().collect();
            b.windows(3).enumerate().any(|(i, w)| {
                w[0] == '[' && w[2] == ']' && !matches!(w[1], '^' | ']' | '\\' | '[') && (i == 0 || b[i - 1] != '\\')
            })
        };
        !alts.is_empty() && alts.iter().all(|a| bracketed(a))
    }

    /// Direct `ps | grep` searches that can match the grep process itself: the grep pattern has no
    /// `[x]` class in each alternative and no later inverted grep stage drops grep lines.
    fn unguarded_ps_grep(src: &str) -> usize {
        let cmds = simple_commands(src);
        let mut n = 0;
        let mut i = 0;
        while i < cmds.len() {
            // One pipeline: commands i..=j.
            let mut j = i;
            while cmds[j].1 && j + 1 < cmds.len() {
                j += 1;
            }
            let line = &cmds[i..=j];
            for k in 0..line.len().saturating_sub(1) {
                if program(&line[k].0).as_deref() != Some("ps") {
                    continue;
                }
                let Some(g) = grep_of(&line[k + 1].0) else {
                    continue;
                };
                let safe = !g.fixed
                    && !g.from_file
                    && !g.patterns.is_empty()
                    && g.patterns.iter().all(|p| self_safe_pattern(p, g.ere));
                let dropped = line[k + 2..].iter().any(|(w, _)| grep_of(w).is_some_and(|g| drops_grep_lines(&g)));
                if !safe && !dropped {
                    n += 1;
                }
            }
            i = j + 1;
        }
        n
    }

    #[test]
    fn shell_checks_find_command_positions_only() {
        for (src, want) in [
            ("ss -tlnp", vec!["ss"]),
            ("/bin/ps aux", vec!["ps"]),
            ("echo \"$(ip addr)\"", vec!["ip"]),
            ("x=$(free -m) && LANG=C uptime", vec!["free", "uptime"]),
            ("test -f x || sudo -n /usr/sbin/sysctl -a; `pidof sshd`", vec!["pidof", "sysctl"]),
            ("if true; then top -bn1 2>&1 | head; fi", vec!["top"]),
            ("cat /proc/uptime", vec![]),
            ("echo 'ps aux' \"ss -t\" # ip addr", vec![]),
            ("awk '{print $1}' /proc/loadavg | sed 's/ip/x/'", vec![]),
            ("for p in /proc/[0-9]*; do cat \"$p/stat\"; done", vec![]),
            ("docker ps --format x", vec![]),
            ("env ss -ln", vec!["ss"]),
            ("command ps aux", vec!["ps"]),
            ("command -v ps >/dev/null && echo yes", vec![]),
            ("env -i -u HOME -C /tmp LANG=C free -m", vec!["free"]),
            ("env -S 'ip addr'", vec!["ip"]),
            ("timeout -s KILL -k 5 10s ps aux", vec!["ps"]),
            ("timeout --signal=TERM 3 ss -t", vec!["ss"]),
            ("nice -n 10 ionice -c3 -n7 uptime", vec!["uptime"]),
            ("nice -10 top -bn1", vec!["top"]),
            ("ionice -p 1", vec![]),
            ("sudo -u root -- pidof sshd", vec!["pidof"]),
            ("exec -a name nohup vmstat 1", vec!["vmstat"]),
            ("ps aux; ps -ef", vec!["ps", "ps"]),
            ("sudo -k ps aux", vec!["ps"]),
            ("sudo -K", vec![]),
            ("2>/dev/null ps aux", vec!["ps"]),
            ("< /dev/null ps aux", vec!["ps"]),
            ("2> /dev/null ss -tlnp", vec!["ss"]),
            (">/dev/null 2>&1 &>>log LANG=C free -m", vec!["free"]),
            ("x=1 >>out <in uptime", vec!["uptime"]),
            ("sudo 2>/dev/null pidof sshd", vec!["pidof"]),
            ("> /dev/null", vec![]),
        ] {
            assert_eq!(procps_tools(src), want, "{src}");
        }
        for (src, unguarded) in [
            ("ps aux | grep nginx", 1),
            ("ps aux | grep -o foo", 1),
            ("ps aux | grep -q bar", 1),
            ("ps aux | grep '[^n]ginx'", 1),
            ("ps aux | grep -F '[n]ginx'", 1),
            ("ps aux | grep nginx | grep -v foo", 1),
            ("v=$(ps -eo args= | grep -o 'a[0-9]*\\|b') || echo unknown", 1),
            ("ps aux | grep -E '[n]ginx|apache'", 1),
            ("ps aux | grep '[n]ginx'", 0),
            ("ps aux | grep -E '[n]ginx|[a]pache'", 0),
            ("ps aux | grep -e '[n]ginx' -e '[h]ttpd'", 0),
            ("ps aux | grep foo | grep -v grep", 0),
            ("ps aux | grep -i \"{{name}}\" | grep -v grep | head", 0),
            ("docker ps | grep nginx", 0),
            ("ps eww -p 1 | tail -1 | tr ' ' '\\n' | grep '='", 0),
            ("ps -axo comm= | awk -F/ '{print $NF}' | grep -c trivy", 0),
            ("ps aux > /tmp/x; grep nginx /tmp/x", 0),
            ("ps aux | grep nginx | grep -v pgrep", 1),
            ("ps aux | grep nginx | grep -v greppy", 1),
            ("ps aux | grep nginx | grep -vx grep", 1),
            ("ps aux | grep nginx | grep -v -f skip.txt", 1),
            ("ps aux | egrep 'nginx|httpd'", 1),
            ("ps aux | grep nginx; ps aux | grep nginx", 2),
            ("ps aux | grep nginx | grep -v '[g]rep'", 0),
            ("ps aux | grep nginx | egrep -v '(e|f)?grep'", 0),
            ("ps aux | grep nginx | egrep -v '(e|f)grep'", 1),
            ("ps aux | grep nginx | fgrep -v grep", 0),
            ("ps aux | grep nginx | grep --invert-match -i GREP", 0),
            ("ps aux | grep nginx | grep -vw grep", 0),
            ("command ps aux | grep nginx", 1),
            ("ps aux | grep nginx | grep -v '^[g]rep$'", 1),
            ("ps aux | grep nginx | grep -v nginx", 1),
            ("ps aux | env -S 'grep -i' '[n]ginx'", 0),
            ("ps aux | env -S 'grep -i' 'nginx'", 1),
            ("ps aux | env -S grep", 1),
            ("ps aux | grep nginx | env --split-string='grep -v' grep", 0),
            ("2>/dev/null ps aux | grep nginx", 1),
            ("ps aux | 2>/dev/null grep nginx", 1),
            ("ps aux | 2> /dev/null grep '[n]ginx'", 0),
        ] {
            assert_eq!(unguarded_ps_grep(src), unguarded, "{src}");
        }
    }

    /// Shell functions of the library files that `keep` selects, as `file/os:function`, with their commands.
    fn shell_functions(keep: impl Fn(&str, &str) -> bool) -> Vec<(String, String, String, String)> {
        let lib = Library::load();
        let mut out = Vec::new();
        for ((file, os), content) in lib.files.iter().filter(|((f, o), _)| keep(f, o)) {
            let mut cat = actionbook::FunctionCatalog::new();
            cat.add_file(file, content).unwrap();
            for f in cat.functions().filter(|f| f.kind == "shell") {
                out.push((file.clone(), os.clone(), f.name.clone(), f.command.clone()));
            }
        }
        out
    }

    /// Linux base checks must run on minimal images, so they avoid procps and iproute2. The four
    /// listed functions predate the rule; any new use (also another one in a listed function), or a
    /// listed one that no longer needs its tools, fails this test.
    #[test]
    fn linux_basic_files_avoid_procps_and_iproute2() {
        let known: BTreeMap<&str, Vec<&str>> = [
            ("jvm_basic:jvm_processes", vec!["ps"]),
            ("kafka_basic:kafka_version", vec!["ps"]),
            ("os_basic:top_processes", vec!["ps"]),
            ("tomcat_basic:tomcat_version", vec!["pgrep", "ps"]),
        ]
        .into_iter()
        .collect();
        let found: BTreeMap<String, Vec<String>> = shell_functions(|f, o| o == "linux" && f.ends_with("_basic"))
            .into_iter()
            .map(|(file, _, name, cmd)| (format!("{file}:{name}"), procps_tools(&cmd)))
            .filter(|(_, tools)| !tools.is_empty())
            .collect();
        let found: BTreeMap<&str, Vec<&str>> =
            found.iter().map(|(k, v)| (k.as_str(), v.iter().map(String::as_str).collect())).collect();
        assert_eq!(found, known, "procps/iproute2 use in Linux *_basic files changed");
    }

    /// How many unguarded `ps | grep` searches each function has, for functions with any.
    fn unguarded_ps_grep_counts(funcs: &[(String, String, String, String)]) -> BTreeMap<String, usize> {
        funcs
            .iter()
            .map(|(file, os, name, cmd)| (format!("{file}/{os}:{name}"), unguarded_ps_grep(cmd)))
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// The `ps | grep` searches that predate the rule, one each.
    const KNOWN_PS_GREP: &[(&str, usize)] = &[
        ("kafka_basic/darwin:kafka_version", 1),
        ("kafka_basic/linux:kafka_version", 1),
        ("tomcat_basic/darwin:tomcat_version", 1),
        ("tomcat_basic/linux:tomcat_version", 1),
    ];

    /// A `ps | grep` search must not match itself. The listed version lookups predate the rule; any
    /// new one, also a second one in a listed function, or a listed one that is fixed, fails this test.
    #[test]
    fn ps_grep_searches_do_not_match_themselves() {
        let known: BTreeMap<String, usize> = KNOWN_PS_GREP.iter().map(|(k, n)| (k.to_string(), *n)).collect();
        let all = shell_functions(|_, o| o == "linux" || o == "darwin");
        assert!(all.len() > 500, "only {} shell functions seen", all.len());
        assert_eq!(unguarded_ps_grep_counts(&all), known, "unguarded ps | grep searches changed");
    }

    #[test]
    fn a_second_search_in_a_listed_function_is_counted() {
        let f = |cmd: &str| {
            vec![("kafka_basic".to_string(), "linux".to_string(), "kafka_version".to_string(), cmd.to_string())]
        };
        let one = unguarded_ps_grep_counts(&f("ps aux | grep kafka"));
        let two = unguarded_ps_grep_counts(&f("ps aux | grep kafka\nps aux | grep nginx"));
        assert_eq!(one, BTreeMap::from([("kafka_basic/linux:kafka_version".to_string(), 1)]));
        assert_eq!(two, BTreeMap::from([("kafka_basic/linux:kafka_version".to_string(), 2)]));
        assert_ne!(two, one);
    }

    /// `base#digits` constants inside `$((...))`, such as `$((16#ff))`. They are a bash/ksh extension;
    /// POSIX `sh` (dash, ash) rejects them. Quotes, escapes and comments are tracked per nesting level
    /// (`$(...)`, `` `...` ``, `"..."`, `$((...))`), so command text inside a substitution is never
    /// read as arithmetic and its quotes never end an outer level. `${v#p}` is not a base constant.
    fn arithmetic_radixes(src: &str) -> usize {
        #[derive(Clone, Copy, PartialEq)]
        enum Lv {
            /// The command line itself, `$(...)` (with its open parens) or `` `...` ``.
            Top,
            Sub(usize),
            Tick,
            Dq,
            /// `$((...))` with its open parens.
            Arith(usize),
        }
        let c: Vec<char> = src.chars().collect();
        let at_word_start = |i: usize| i == 0 || c[i - 1].is_whitespace() || ";|&()`".contains(c[i - 1]);
        let radix_base_before = |i: usize| {
            let mut j = i;
            while j > 0 && c[j - 1].is_ascii_digit() {
                j -= 1;
            }
            j < i && (j == 0 || !(c[j - 1].is_ascii_alphanumeric() || "_${#".contains(c[j - 1])))
        };
        let mut n = 0;
        let mut stack = vec![Lv::Top];
        let mut i = 0;
        while i < c.len() {
            let ch = c[i];
            let lv = *stack.last().unwrap_or(&Lv::Top);
            let shell = matches!(lv, Lv::Top | Lv::Sub(_) | Lv::Tick);
            if ch == '\\' {
                i += 2;
                continue;
            }
            if ch == '$' && c.get(i + 1) == Some(&'(') {
                if c.get(i + 2) == Some(&'(') {
                    stack.push(Lv::Arith(0));
                    i += 3;
                } else {
                    stack.push(Lv::Sub(0));
                    i += 2;
                }
                continue;
            }
            if ch == '`' {
                if lv == Lv::Tick {
                    stack.pop();
                } else {
                    stack.push(Lv::Tick);
                }
                i += 1;
                continue;
            }
            match (lv, ch) {
                (_, '\'') if shell => {
                    i += 1;
                    while i < c.len() && c[i] != '\'' {
                        i += 1;
                    }
                }
                (_, '"') if shell => stack.push(Lv::Dq),
                (Lv::Dq, '"') => {
                    stack.pop();
                }
                (_, '#') if shell && at_word_start(i) => {
                    while i + 1 < c.len() && c[i + 1] != '\n' {
                        i += 1;
                    }
                }
                (Lv::Sub(d), '(') => *stack.last_mut().unwrap() = Lv::Sub(d + 1),
                (Lv::Sub(0), ')') => {
                    stack.pop();
                }
                (Lv::Sub(d), ')') => *stack.last_mut().unwrap() = Lv::Sub(d - 1),
                (Lv::Arith(d), '(') => *stack.last_mut().unwrap() = Lv::Arith(d + 1),
                (Lv::Arith(0), ')') => {
                    if c.get(i + 1) == Some(&')') {
                        i += 1;
                    }
                    stack.pop();
                }
                (Lv::Arith(d), ')') => *stack.last_mut().unwrap() = Lv::Arith(d - 1),
                (Lv::Arith(_), '#') if radix_base_before(i) => n += 1,
                _ => {}
            }
            i += 1;
        }
        n
    }

    #[test]
    fn arithmetic_radixes_flag_base_constants_only() {
        for (src, want) in [
            ("for h in $(cat x); do echo $((16#$h)); done", 1),
            ("echo $(( 16#ff ))", 1),
            ("echo $((2#1010))", 1),
            ("echo $((8#17)) $((36#zz + 1))", 2),
            ("echo \"$((16#$h))\"", 1),
            ("echo $(( (16#f0) + $((2#1)) ))", 2),
            ("echo $((10#$n + 16#a))", 2),
            ("awk '{printf \"%d\\n\", strtonum(\"0x\" $1)}' f", 0),
            ("awk '{print $((16#ff))}' f", 0),
            ("echo '$((16#ff))'", 0),
            ("# echo $((16#ff))\necho hi", 0),
            ("echo hi # $((16#ff))", 0),
            ("echo \\$((16#ff))", 0),
            ("v=${var#prefix}; w=${x#16}; n=${#s}", 0),
            ("echo $(( ${#s} + 1 )) $#", 0),
            ("echo $((a + b))", 0),
            ("printf '%d\\n' 0x$h", 0),
            // Command substitutions keep their own quotes, inside and outside `$((...))`.
            ("echo $(( $(echo 1 | tr -d ')') + 16#ff ))", 1),
            ("echo $(( $(echo '16#ff' | wc -c) ))", 0),
            ("echo \"$(echo 'a\"b')\" $((2#11))", 1),
            ("echo \"$(awk -F'\"' '{print $2}' f)\" $((16#ff))", 1),
            ("echo `echo ')'` $((16#ff))", 1),
        ] {
            assert_eq!(arithmetic_radixes(src), want, "{src}");
        }
    }

    /// The `$((N#...))` constants that predate the rule, by function.
    const KNOWN_ARITH_RADIX: &[(&str, usize)] = &[("os_basic/linux:listening_ports", 1)];

    fn arithmetic_radix_counts(funcs: &[(String, String, String, String)]) -> BTreeMap<String, usize> {
        funcs
            .iter()
            .map(|(file, os, name, cmd)| (format!("{file}/{os}:{name}"), arithmetic_radixes(cmd)))
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// Shell functions run under the host's `/bin/sh`, which is dash or ash on minimal images, so
    /// `$((16#$h))` and other base constants fail there. The listed function predates the rule; any
    /// new one, also a second one in the listed function, or the listed one fixed, fails this test.
    #[test]
    fn shell_functions_avoid_arithmetic_radix_constants() {
        let known: BTreeMap<String, usize> = KNOWN_ARITH_RADIX.iter().map(|(k, n)| (k.to_string(), *n)).collect();
        let all = shell_functions(|_, o| o == "linux" || o == "darwin");
        assert!(all.len() > 500, "only {} shell functions seen", all.len());
        assert_eq!(
            arithmetic_radix_counts(&all),
            known,
            "`$((N#...))` base constants are not POSIX sh (dash/ash reject them); convert with printf/awk instead, \
             and lower KNOWN_ARITH_RADIX when fixing a listed function"
        );
    }
}
