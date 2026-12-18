// SPDX-License-Identifier: AGPL-3.0-only

//! Template tags: short lowercase words for grouping and filtering (`ops`, `daily`), read from the
//! header's `@tags` (ported from ctrlbay `PageTags`).

pub const MAX: usize = 10;
pub const MAX_LENGTH: usize = 32;

fn valid(t: &str) -> bool {
    let b = t.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_LENGTH
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The value of `@tags` ("a, b").
pub fn parse(csv: &str) -> Result<Vec<String>, String> {
    let raw: Vec<String> = csv.split(',').filter(|t| !t.trim().is_empty()).map(str::to_string).collect();
    normalize(&raw)
}

/// Trimmed, lowercased and de-duplicated, in order.
pub fn normalize(tags: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let s = t.trim().to_lowercase();
        if s.is_empty() {
            continue;
        }
        if !valid(&s) {
            return Err(format!(
                "tag \"{s}\" must be 1-{MAX_LENGTH} of a-z, 0-9 and -, starting with a letter or digit"
            ));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.len() > MAX {
        return Err(format!("at most {MAX} tags"));
    }
    Ok(out)
}

/// Tags of a copy saved again from a new header: every tag of the new header, then the current
/// tags less the ones the old header had and the new one dropped; capped at [`MAX`].
pub fn merge(current: &[String], old_header: &[String], new_header: &[String]) -> Vec<String> {
    let mut out: Vec<String> = new_header.to_vec();
    for t in current {
        if out.len() >= MAX {
            break;
        }
        if (!old_header.contains(t) || new_header.contains(t)) && !out.contains(t) {
            out.push(t.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn normalize_trims_lowercases_and_deduplicates() {
        assert_eq!(normalize(&v(&[" Host ", "ai", "HOST", ""])).unwrap(), v(&["host", "ai"]));
        assert_eq!(parse("a, b,,").unwrap(), v(&["a", "b"]));
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn normalize_rejects_bad_tags_and_too_many() {
        assert!(normalize(&v(&["two words"])).is_err());
        assert!(normalize(&v(&["-lead"])).is_err());
        assert!(normalize(&["x".repeat(33)]).is_err());
        assert!(normalize(&v(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"])).is_err());
    }

    #[test]
    fn merge_puts_the_header_tags_back_and_keeps_peoples_own() {
        let got = merge(&v(&["host", "prod", "disk"]), &v(&["host", "cpu", "disk"]), &v(&["host", "cpu", "network"]));
        assert_eq!(got, v(&["host", "cpu", "network", "prod"]));
        let got = merge(
            &v(&["health", "host", "cpu", "disk", "prod"]),
            &v(&["health", "host", "cpu", "disk"]),
            &v(&["health", "host", "single", "default"]),
        );
        assert_eq!(got, v(&["health", "host", "single", "default", "prod"]));
    }

    #[test]
    fn merge_stops_at_the_limit() {
        let ten = v(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]);
        assert_eq!(merge(&ten, &[], &v(&["k"])), v(&["k", "a", "b", "c", "d", "e", "f", "g", "h", "i"]));
    }
}
