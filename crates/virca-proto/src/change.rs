// SPDX-License-Identifier: AGPL-3.0-only

//! Change records shared by VSERV (`audit_log`) and VPILOT (`pilot_audit`): one row shape, one
//! secret rule and one way to write old -> new. Each side has one audit point in its store that
//! every setting or managed-object write goes through; histories are views of that audit.
//!
//! Row shape: `at_ms, actor, action, target, detail, old_value, new_value, secret`. A change has
//! `new_value` set; `old_value` is NULL when nothing existed before; a secret keeps neither value.

/// The action of a setting-table change; its target is the setting key.
pub const SETTING_CHANGE: &str = "setting.change";

/// Columns a change adds to an audit table (both sides create them in their schema).
pub const COLUMNS: &str = "old_value TEXT, new_value TEXT, secret INTEGER NOT NULL DEFAULT 0";

/// A secret by its key's name (token, secret, password, api key, sealed), or a value that is or
/// holds a sealed `v1:<hex>` value or an argon2 hash. `notify.webhooks` holds credential URLs.
pub fn is_secret(key: &str, value: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let words: Vec<&str> = k.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    words.iter().any(|w| matches!(*w, "token" | "secret" | "password" | "passwd" | "apikey" | "sealed"))
        || (words.contains(&"api") && words.contains(&"key"))
        || k == "notify.webhooks"
        || contains_sealed(value)
        || value.starts_with("$argon2")
}

/// A `v1:<hex>` sealed value anywhere in `v` (also inside a JSON value).
pub fn contains_sealed(v: &str) -> bool {
    v.match_indices("v1:").any(|(i, _)| {
        let rest = &v.as_bytes()[i + 3..];
        rest.len() >= 32 && rest[..32].iter().all(|b| b.is_ascii_hexdigit())
    })
}

/// What a change stores: `(old, new)` as given, or empty values for a secret (old stays NULL
/// when nothing existed before).
pub fn stored<'a>(old: Option<&'a str>, new: &'a str, secret: bool) -> (Option<&'a str>, &'a str) {
    if secret {
        (old.map(|_| ""), "")
    } else {
        (old, new)
    }
}

/// Old and new value of the fields that changed, as `a=b · c=d` (only changed fields).
pub fn field_diff(fields: &[(&str, String, String)]) -> (String, String) {
    let changed: Vec<_> = fields.iter().filter(|(_, o, n)| o != n).collect();
    let old = changed.iter().map(|f| format!("{}={}", f.0, f.1)).collect::<Vec<_>>().join(" · ");
    let new = changed.iter().map(|f| format!("{}={}", f.0, f.2)).collect::<Vec<_>>().join(" · ");
    (old, new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_by_name_or_value_and_only_changed_fields_in_a_diff() {
        for k in ["llm.api_key", "chat.slack.bot_token", "notify.smtp.password", "x.secret", "notify.webhooks"] {
            assert!(is_secret(k, "plain"), "{k}");
        }
        assert!(is_secret("x.y", &format!("v1:{}", "a".repeat(40))));
        assert!(is_secret("x.y", &format!(r#"[{{"s":"v1:{}"}}]"#, "0".repeat(40))));
        assert!(!is_secret("llm.model", "claude"));
        assert_eq!(stored(Some("a"), "b", true), (Some(""), ""));
        assert_eq!(stored(None, "b", true), (None, ""));
        let (o, n) = field_diff(&[("a", "1".into(), "1".into()), ("b", "x".into(), "y".into())]);
        assert_eq!((o.as_str(), n.as_str()), ("b=x", "b=y"));
    }
}
