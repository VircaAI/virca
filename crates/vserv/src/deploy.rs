// SPDX-License-Identifier: AGPL-3.0-only

//! Keeps each vgent `lib/` equal to what is deployed to its action group and OS.
//!
//! vserv sends a signed manifest (path + sha256 of every file). vgent answers with the paths it is
//! missing, vserv sends those contents, vgent writes them, removes everything else and reports the
//! digest it now has. Sync is separate from runs: a run only checks hashes and never repairs.

use virca_proto::msg::{LibContent, LibFile, LibFiles, LibNeed, LibSync, LibSynced};
use virca_proto::{kind, sign};

use crate::registry::State;
use crate::store::Host;

/// File path of a function file inside vgent `lib/`.
pub fn lib_path(name: &str) -> String {
    format!("{name}.yaml")
}

/// What `host` must have, from the deployments of its action group and OS.
pub fn manifest(s: &State, host: &Host) -> anyhow::Result<Vec<LibFile>> {
    Ok(s.store
        .deployments(Some(&host.action_group), Some(crate::content::fn_os(&host.os_type)))?
        .into_iter()
        .map(|d| LibFile { path: lib_path(&d.name), sha256: d.sha256 })
        .collect())
}

/// Sends the current manifest to a connected, accepted host.
pub async fn push(s: &State, host_id: &str) -> anyhow::Result<()> {
    let Some(host) = s.store.get(host_id)? else { return Ok(()) };
    if host.state != "accepted" {
        return Ok(());
    }
    let Some(tx) = s.sender(host_id) else { return Ok(()) };
    let files = manifest(s, &host)?;
    let digest = sign::manifest_digest(&files);
    if digest == host.lib_digest && host.lib_state == "ok" {
        return Ok(());
    }
    if host.lib_state == "ok" || host.lib_state.is_empty() {
        s.lib_retries.lock().unwrap().remove(host_id);
    }
    let body = LibSync { signature: sign::sign(&s.keys.sign, &digest), digest: digest.clone(), files };
    s.store.set_lib_state(host_id, "syncing", None)?;
    let env = virca_proto::envelope(kind::LIB_SYNC, uuid::Uuid::new_v4().to_string(), String::new(), &body)?;
    tx.send(Ok(env)).await.map_err(|_| anyhow::anyhow!("connection closed"))?;
    tracing::info!(target: "deploy", host = %host.hostname, %digest, "lib sync sent");
    Ok(())
}

/// Pushes to every connected host in `group` (all groups when `None`).
pub async fn push_group(s: &State, group: Option<&str>) {
    for id in s.connected_ids() {
        let Ok(Some(h)) = s.store.get(&id) else { continue };
        if group.is_none_or(|g| g == h.action_group) {
            if let Err(e) = push(s, &id).await {
                tracing::warn!(target: "deploy", host = %h.hostname, error = %e, "lib sync failed");
            }
        }
    }
}

/// vgent asked for file contents. Only files in the host's current manifest are served.
pub async fn on_need(s: &State, host_id: &str, need: LibNeed) -> anyhow::Result<()> {
    let Some(host) = s.store.get(host_id)? else { return Ok(()) };
    let Some(tx) = s.sender(host_id) else { return Ok(()) };
    let deployed = s.store.deployed_contents(&host.action_group, crate::content::fn_os(&host.os_type))?;
    let files: Vec<LibContent> = deployed
        .into_iter()
        .filter(|(name, _, _)| need.paths.contains(&lib_path(name)))
        .map(|(name, content, _)| LibContent { path: lib_path(&name), content })
        .collect();
    let env = virca_proto::envelope(
        kind::LIB_FILES,
        uuid::Uuid::new_v4().to_string(),
        String::new(),
        &LibFiles { digest: need.digest, files },
    )?;
    tx.send(Ok(env)).await.map_err(|_| anyhow::anyhow!("connection closed"))?;
    Ok(())
}

/// Resync attempts after a failed or stale sync before giving up until the next deploy or reconnect.
const MAX_LIB_RETRIES: u32 = 3;

/// Records the outcome. Returns true when the lib should be pushed again (failed or out of date).
pub fn on_synced(s: &State, host_id: &str, r: LibSynced) -> anyhow::Result<bool> {
    let Some(host) = s.store.get(host_id)? else { return Ok(false) };
    let want = sign::manifest_digest(&manifest(s, &host)?);
    let state = if !r.ok {
        "error"
    } else if r.digest == want {
        "ok"
    } else {
        "mismatch"
    };
    s.store.set_lib_state(host_id, state, Some(&r.digest))?;
    if r.ok {
        tracing::info!(target: "deploy", host = %host.hostname, state, "lib synced");
    } else {
        tracing::warn!(target: "deploy", host = %host.hostname, error = %r.error, "lib sync failed on vgent");
    }
    let mut retries = s.lib_retries.lock().unwrap();
    if state == "ok" {
        retries.remove(host_id);
        return Ok(false);
    }
    let n = retries.entry(host_id.to_string()).or_default();
    *n += 1;
    Ok(*n <= MAX_LIB_RETRIES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_synced_retries_up_to_three_times_and_resets_on_ok() {
        let s = State::for_test();
        let hello = virca_proto::msg::Hello {
            virca_id: "h1".into(),
            version: "0.1".into(),
            hostname: "web-1".into(),
            os_type: "linux".into(),
            os_name: "linux".into(),
            os_version: "1".into(),
            os_arch: "x86_64".into(),
            action_group: "g1".into(),
            tags: vec![],
            fingerprint: "fp".into(),
            cores: 2,
            heartbeat_interval_sec: 5,
            started_ms: 0,
            run_user: String::new(),
        };
        s.store.upsert_hello(&hello, "accepted", 1).unwrap();
        let want = sign::manifest_digest(&[]);

        // Three failed/mismatch reports ask for a retry; the 4th stops retrying.
        for attempt in 1..=3 {
            let retry =
                on_synced(&s, "h1", LibSynced { digest: "wrong".into(), ok: true, error: String::new() }).unwrap();
            assert!(retry, "attempt {attempt} should trigger resync");
        }
        let fourth = on_synced(&s, "h1", LibSynced { digest: "wrong".into(), ok: false, error: "io".into() }).unwrap();
        assert!(!fourth, "4th consecutive failure must stop retrying");

        // A matching ok sync clears the retry counter.
        let ok = on_synced(&s, "h1", LibSynced { digest: want, ok: true, error: String::new() }).unwrap();
        assert!(!ok);
        assert_eq!(s.store.get("h1").unwrap().unwrap().lib_state, "ok");
        assert!(on_synced(&s, "h1", LibSynced { digest: "wrong".into(), ok: true, error: String::new() }).unwrap());
    }
}
