// SPDX-License-Identifier: AGPL-3.0-only

//! Built-in model pricing table, integer micro-USD cost calculation, token estimation, and URL helpers.

use crate::types::{CanonicalMsg, Provider, ToolDef};

pub fn usd_to_micros(usd: f64) -> u64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    (usd * 1_000_000.0).round() as u64
}

pub fn micros_to_usd(micros: u64) -> f64 {
    (micros as f64) / 1_000_000.0
}

/// Parses `u` as an `http`/`https` URL with a host and no userinfo, query or fragment.
fn plain_http_url(u: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(u).ok()?;
    let plain = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|h| !h.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    plain.then_some(url)
}

/// True for an `http`/`https` URL on `localhost`, `127.0.0.1` or `[::1]` with no userinfo,
/// query or fragment.
pub fn is_loopback(u: &str) -> bool {
    plain_http_url(u).is_some_and(|url| matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
}

/// True for a plain `https` URL, or a plain `http` one on a loopback host (see [`is_loopback`]).
pub fn https_or_loopback(u: &str) -> bool {
    plain_http_url(u).is_some_and(|url| url.scheme() == "https") || is_loopback(u)
}

/// `scheme://host:port` of `u`, for telling whether two endpoints are the same server.
pub fn url_origin(u: &str) -> Option<String> {
    let url = reqwest::Url::parse(u.trim()).ok()?;
    Some(format!("{}://{}:{}", url.scheme(), url.host_str()?, url.port_or_known_default()?))
}

pub fn builtin_prices_per_1m(provider: Provider, model: &str) -> (f64, f64) {
    let m = model.to_ascii_lowercase();
    if m.contains("haiku") {
        return (0.80, 4.00);
    }
    if m.contains("sonnet") {
        return (3.00, 15.00);
    }
    if m.contains("opus") || m.contains("fable") {
        return (15.00, 75.00);
    }
    if m.contains("gpt-4o-mini") {
        return (0.15, 0.60);
    }
    if m.contains("gpt-4o") {
        return (2.50, 10.00);
    }
    if m.contains("gpt-4.1-nano") {
        return (0.10, 0.40);
    }
    if m.contains("gpt-4.1-mini") {
        return (0.40, 1.60);
    }
    if m.contains("gpt-4.1") {
        return (2.00, 8.00);
    }
    if m.contains("gpt-5-nano") {
        return (0.05, 0.40);
    }
    if m.contains("gpt-5-mini") {
        return (0.25, 2.00);
    }
    if m.contains("gpt-5") {
        return (1.25, 10.00);
    }
    if m.contains("o4-mini") || m.contains("o3-mini") || m.contains("o1-mini") {
        return (1.10, 4.40);
    }
    if m.contains("o3") || m.contains("o1") {
        return (2.00, 8.00);
    }
    if m.contains("gemini-2.5-flash-lite") {
        return (0.10, 0.40);
    }
    if m.contains("gemini-2.5-flash") {
        return (0.30, 2.50);
    }
    if m.contains("gemini-2.5-pro") {
        return (1.25, 10.00);
    }
    if m.contains("gemini-2.0-flash-lite") {
        return (0.075, 0.30);
    }
    if m.contains("gemini-2.0-flash") {
        return (0.10, 0.40);
    }
    if m.contains("gemini-1.5-pro") {
        return (1.25, 5.00);
    }
    if m.contains("gemini-1.5-flash") {
        return (0.075, 0.30);
    }
    match provider {
        Provider::Anthropic => (3.00, 15.00),
        Provider::OpenAi => (2.50, 10.00),
        Provider::Gemini => (0.30, 2.50),
    }
}

/// Computes integer cost in micro-USD (1 USD = 1_000_000 micros).
/// Price per 1M tokens in USD equals micro-USD per single token.
pub fn compute_cost_micros(
    prov: Provider,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    price_in: f64,
    price_out: f64,
) -> u64 {
    if price_in <= 0.0 && price_out <= 0.0 {
        return 0;
    }
    // Anthropic reports `input_tokens` excluding cache tokens; OpenAI & Gemini include cached tokens
    // in `prompt_tokens` / `promptTokenCount`.
    let uncached_input = match prov {
        Provider::Anthropic => input_tokens,
        Provider::OpenAi | Provider::Gemini => input_tokens.saturating_sub(cache_read_tokens),
    };
    let micros = (uncached_input as f64) * price_in
        + (cache_read_tokens as f64) * (price_in * 0.1)
        + (cache_write_tokens as f64) * (price_in * 1.25)
        + (output_tokens as f64) * price_out;
    if !micros.is_finite() || micros <= 0.0 {
        0
    } else {
        micros.round() as u64
    }
}

pub fn estimate_input_tokens(system: &str, messages: &[CanonicalMsg], tools: &[ToolDef]) -> u64 {
    let mut bytes = system.len();
    for m in messages {
        match m {
            CanonicalMsg::User { text } => bytes += text.len(),
            CanonicalMsg::Assistant { text, tool_calls } => {
                bytes += text.len();
                for tc in tool_calls {
                    bytes += tc.name.len() + tc.input.to_string().len();
                }
            }
            CanonicalMsg::ToolResults { results } => {
                for r in results {
                    bytes += r.tool_name.len() + r.content.len();
                }
            }
        }
    }
    for t in tools {
        bytes += t.name.len() + t.description.len() + t.input_schema.to_string().len();
    }
    ((bytes as u64).saturating_add(3) / 4).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_checks_parse_structurally() {
        for ok in ["http://localhost:11434", "http://127.0.0.1/v1", "https://[::1]:8443/", "http://LOCALHOST"] {
            assert!(is_loopback(ok), "{ok}");
            assert!(https_or_loopback(ok), "{ok}");
        }
        assert!(https_or_loopback("https://api.openai.com/v1"));
        for bad in [
            "http://localhost@evil.example",
            "http://user:pw@127.0.0.1",
            "http://127.0.0.1.evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1?x=1",
            "http://127.0.0.1#frag",
            "ftp://127.0.0.1",
            "http://example.com",
            "localhost:8080",
        ] {
            assert!(!is_loopback(bad), "{bad}");
            assert!(!https_or_loopback(bad), "{bad}");
        }
        assert_eq!(url_origin("https://api.openai.com/v1").as_deref(), Some("https://api.openai.com:443"));
        assert_eq!(url_origin("https://api.openai.com:443"), url_origin("https://API.openai.com/"));
        assert_ne!(url_origin("http://127.0.0.1:8080"), url_origin("http://127.0.0.1:8081"));
        for bad in
            ["https://user@api.openai.com", "https://api.openai.com/?q=1", "https://api.openai.com/#x", "https://"]
        {
            assert!(!https_or_loopback(bad), "{bad}");
        }
    }
}
