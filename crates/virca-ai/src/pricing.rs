// SPDX-License-Identifier: AGPL-3.0-only

//! Built-in model pricing table, integer micro-USD cost calculation, token estimation, and URL helpers.

use crate::types::{CanonicalMsg, Provider, ToolDef, Usage};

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

/// One list-price entry: USD per 1M input and output tokens, and the cache-read price as a fraction
/// of the input price.
struct PriceRow {
    tags: &'static [&'static str],
    input_per_1m: f64,
    output_per_1m: f64,
    cache_read_multiplier: f64,
}

const fn row(
    tags: &'static [&'static str],
    input_per_1m: f64,
    output_per_1m: f64,
    cache_read_multiplier: f64,
) -> PriceRow {
    PriceRow { tags, input_per_1m, output_per_1m, cache_read_multiplier }
}

/// The first matching row wins. Tags use hyphens because `list_price` normalizes `.` to `-`.
const LIST_PRICES: &[PriceRow] = &[
    // Haiku 5 is the standard tier (prompts up to 100k tokens); longer prompts are not modeled.
    row(&["haiku-5"], 0.10, 0.50, 0.10),
    row(&["haiku-4-5"], 1.00, 5.00, 0.10),
    row(&["haiku"], 0.80, 4.00, 0.10),
    row(&["sonnet-5-6", "sonnet-5-5"], 2.00, 10.00, 0.05),
    row(&["sonnet-5"], 2.00, 10.00, 0.10),
    row(&["sonnet"], 3.00, 15.00, 0.10),
    row(&["opus-5-6", "opus-5-5"], 4.00, 20.00, 0.05),
    row(&["opus-5", "opus-4-8", "opus-4-7", "opus-4-6", "opus-4-5"], 5.00, 25.00, 0.10),
    row(&["fable-5-2"], 8.00, 40.00, 0.025),
    row(&["fable-5-1"], 10.00, 50.00, 0.025),
    row(&["fable-5"], 10.00, 50.00, 0.10),
    row(&["opus", "fable"], 15.00, 75.00, 0.10),
    row(&["gpt-4o-mini"], 0.15, 0.60, 0.10),
    row(&["gpt-4o"], 2.50, 10.00, 0.10),
    row(&["gpt-4-1-nano"], 0.10, 0.40, 0.10),
    row(&["gpt-4-1-mini"], 0.40, 1.60, 0.10),
    row(&["gpt-4-1"], 2.00, 8.00, 0.10),
    row(&["gpt-6-3-astra", "gpt-6-2-astra"], 8.00, 40.00, 0.05),
    row(&["gpt-6-astra", "gpt-6-0-astra"], 10.00, 50.00, 0.10),
    row(&["gpt-6-2-sol"], 2.00, 10.00, 0.05),
    row(&["gpt-6-sol"], 2.00, 10.00, 0.10),
    row(&["gpt-6-luna"], 0.10, 0.50, 0.10),
    row(&["gpt-5-4-pro", "gpt-5-5-pro"], 30.00, 180.00, 0.10),
    row(&["gpt-5-5"], 5.00, 30.00, 0.10),
    row(&["gpt-5-4-nano"], 0.20, 1.25, 0.10),
    row(&["gpt-5-4-mini"], 0.75, 4.50, 0.10),
    row(&["gpt-5-4"], 2.50, 15.00, 0.10),
    row(&["gpt-5-nano"], 0.05, 0.40, 0.10),
    row(&["gpt-5-mini"], 0.25, 2.00, 0.10),
    row(&["gpt-5"], 1.25, 10.00, 0.10),
    row(&["o4-mini", "o3-mini", "o1-mini"], 1.10, 4.40, 0.10),
    row(&["o3", "o1"], 2.00, 8.00, 0.10),
    row(&["gemini-4-neon"], 3.00, 15.00, 0.05),
    row(&["gemini-4-hydrogen"], 1.50, 7.50, 0.05),
    row(&["gemini-4-carbon"], 4.00, 20.00, 0.05),
    row(&["gemini-3-8-flash"], 1.50, 7.50, 0.10),
    row(&["gemini-3-1-pro"], 2.00, 12.00, 0.10),
    row(&["gemini-2-5-flash-lite"], 0.10, 0.40, 0.10),
    row(&["gemini-2-5-flash"], 0.30, 2.50, 0.10),
    row(&["gemini-2-5-pro"], 1.25, 10.00, 0.10),
    row(&["gemini-2-0-flash-lite"], 0.075, 0.30, 0.10),
    row(&["gemini-2-0-flash"], 0.10, 0.40, 0.10),
    row(&["gemini-1-5-pro"], 1.25, 5.00, 0.10),
    row(&["gemini-1-5-flash"], 0.075, 0.30, 0.10),
];

/// The row for `model`. Dots are normalized to hyphens so dotted and hyphenated spellings match
/// the same row. The last path segment is looked up first, so a router namespace such as `foo1/`
/// cannot win over the model named after it. A tag matches only between non-alphanumeric
/// characters: `o1` is not found in `foo1`, nor `fable-5-2` in `fable-5-20261201`.
fn list_price(model: &str) -> Option<&'static PriceRow> {
    let m = model.to_ascii_lowercase().replace('.', "-");
    let lookup = |name: &str| {
        let has = |tag: &&str| {
            name.match_indices(*tag).any(|(at, _)| {
                !name[..at].ends_with(|c: char| c.is_ascii_alphanumeric())
                    && !name[at + tag.len()..].starts_with(|c: char| c.is_ascii_alphanumeric())
            })
        };
        LIST_PRICES.iter().find(|row| row.tags.iter().any(has))
    };
    let last_segment = m.rsplit('/').next().unwrap_or_default();
    lookup(last_segment).or_else(|| lookup(&m))
}

/// The model to price an answered call as: the one the response names when it is on the list
/// (a gateway alias resolves to it), else the one that was requested.
pub fn billing_model<'a>(requested: &'a str, answered: &'a str) -> &'a str {
    if list_price(answered).is_some() {
        answered
    } else {
        requested
    }
}

/// Built-in list price in USD per 1M `(input, output)` tokens.
pub fn builtin_prices_per_1m(provider: Provider, model: &str) -> (f64, f64) {
    list_price(model).map_or_else(
        || match provider {
            Provider::Anthropic => (3.00, 15.00),
            Provider::OpenAi => (2.50, 10.00),
            Provider::Gemini => (0.30, 2.50),
        },
        |row| (row.input_per_1m, row.output_per_1m),
    )
}

/// Price of a cache-read token as a fraction of the model's input price.
pub fn cache_read_multiplier(model: &str) -> f64 {
    list_price(model).map_or(0.10, |row| row.cache_read_multiplier)
}

/// Computes integer cost in micro-USD (1 USD = 1_000_000 micros).
/// Price per 1M tokens in USD equals micro-USD per single token. `price_in` / `price_out` are the
/// effective prices (built-in or set by hand); `model` picks the cache-read discount on `price_in`.
pub fn compute_cost_micros(prov: Provider, model: &str, usage: &Usage, price_in: f64, price_out: f64) -> u64 {
    if price_in <= 0.0 && price_out <= 0.0 {
        return 0;
    }
    // Anthropic reports `input_tokens` excluding cache tokens; OpenAI & Gemini include cached tokens
    // in `prompt_tokens` / `promptTokenCount`.
    let uncached_input = match prov {
        Provider::Anthropic => usage.input_tokens,
        Provider::OpenAi | Provider::Gemini => usage.input_tokens.saturating_sub(usage.cache_read_tokens),
    };
    let micros = (uncached_input as f64) * price_in
        + (usage.cache_read_tokens as f64) * (price_in * cache_read_multiplier(model))
        + (usage.cache_write_tokens as f64) * (price_in * 1.25)
        + (usage.output_tokens as f64) * price_out;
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

    #[test]
    fn list_prices_follow_the_model_generation() {
        use Provider::{Anthropic, Gemini, OpenAi};
        for (prov, model, price, cache_read) in [
            (Anthropic, "claude-opus-5-6", (4.00, 20.00), 0.05),
            (Anthropic, "claude-opus-5-5", (4.00, 20.00), 0.05),
            (Anthropic, "claude-opus-5", (5.00, 25.00), 0.10),
            (Anthropic, "claude-opus-4-8", (5.00, 25.00), 0.10),
            (Anthropic, "claude-opus-4-7", (5.00, 25.00), 0.10),
            (Anthropic, "claude-opus-4-6", (5.00, 25.00), 0.10),
            (Anthropic, "claude-opus-4-5-20251101", (5.00, 25.00), 0.10),
            (Anthropic, "claude-opus-4.5", (5.00, 25.00), 0.10),
            (Anthropic, "claude-opus-4-1-20250805", (15.00, 75.00), 0.10),
            (Anthropic, "claude-opus-4-20250514", (15.00, 75.00), 0.10),
            (Anthropic, "claude-3-opus-20240229", (15.00, 75.00), 0.10),
            (Anthropic, "claude-fable-5-2", (8.00, 40.00), 0.025),
            (Anthropic, "claude-fable-5.2", (8.00, 40.00), 0.025),
            (Anthropic, "claude-fable-5-1", (10.00, 50.00), 0.025),
            (Anthropic, "claude-fable-5.1", (10.00, 50.00), 0.025),
            (Anthropic, "claude-fable-5", (10.00, 50.00), 0.10),
            (Anthropic, "claude-fable-5-20261201", (10.00, 50.00), 0.10),
            (Anthropic, "claude-sonnet-5-6", (2.00, 10.00), 0.05),
            (Anthropic, "claude-sonnet-5-5", (2.00, 10.00), 0.05),
            (Anthropic, "claude-sonnet-5", (2.00, 10.00), 0.10),
            (Anthropic, "claude-sonnet-4-6", (3.00, 15.00), 0.10),
            (Anthropic, "claude-3-5-sonnet-20241022", (3.00, 15.00), 0.10),
            (Anthropic, "claude-haiku-5-5", (0.10, 0.50), 0.10),
            (Anthropic, "claude-haiku-4-5", (1.00, 5.00), 0.10),
            (Anthropic, "claude-3-5-haiku-20241022", (0.80, 4.00), 0.10),
            (OpenAi, "gpt-6.3-astra", (8.00, 40.00), 0.05),
            (OpenAi, "gpt-6-2-astra", (8.00, 40.00), 0.05),
            (OpenAi, "gpt-6-astra", (10.00, 50.00), 0.10),
            (OpenAi, "gpt-6.2-sol", (2.00, 10.00), 0.05),
            (OpenAi, "gpt-6-2-sol", (2.00, 10.00), 0.05),
            (OpenAi, "gpt-6-sol", (2.00, 10.00), 0.10),
            (OpenAi, "gpt-6-luna", (0.10, 0.50), 0.10),
            (OpenAi, "gpt-5.5-pro", (30.00, 180.00), 0.10),
            (OpenAi, "gpt-5-5-pro", (30.00, 180.00), 0.10),
            (OpenAi, "gpt-5.5", (5.00, 30.00), 0.10),
            (OpenAi, "gpt-5-5", (5.00, 30.00), 0.10),
            (OpenAi, "gpt-5.4-pro", (30.00, 180.00), 0.10),
            (OpenAi, "gpt-5-4-pro", (30.00, 180.00), 0.10),
            (OpenAi, "gpt-5.4", (2.50, 15.00), 0.10),
            (OpenAi, "gpt-5-4", (2.50, 15.00), 0.10),
            (OpenAi, "gpt-5.4-mini", (0.75, 4.50), 0.10),
            (OpenAi, "gpt-5-4-mini", (0.75, 4.50), 0.10),
            (OpenAi, "gpt-5.4-nano-2026-03-17", (0.20, 1.25), 0.10),
            (OpenAi, "gpt-5-mini", (0.25, 2.00), 0.10),
            (OpenAi, "gpt-5-nano", (0.05, 0.40), 0.10),
            (OpenAi, "gpt-5", (1.25, 10.00), 0.10),
            (OpenAi, "gpt-5.9", (1.25, 10.00), 0.10),
            (OpenAi, "gpt-4.10", (2.50, 10.00), 0.10),
            (Gemini, "gemini-4-neon", (3.00, 15.00), 0.05),
            (Gemini, "gemini-4-hydrogen", (1.50, 7.50), 0.05),
            (Gemini, "gemini-4-carbon", (4.00, 20.00), 0.05),
            (Gemini, "gemini-4-unknown", (0.30, 2.50), 0.10),
            (Gemini, "gemini-3.8-flash", (1.50, 7.50), 0.10),
            (Gemini, "gemini-3-8-flash", (1.50, 7.50), 0.10),
            (Gemini, "gemini-3.1-pro", (2.00, 12.00), 0.10),
            (Gemini, "gemini-3-1-pro", (2.00, 12.00), 0.10),
            (Gemini, "gemini-2.5-flash", (0.30, 2.50), 0.10),
            (Gemini, "gemini-2-5-flash", (0.30, 2.50), 0.10),
            (OpenAi, "some-local-model", (2.50, 10.00), 0.10),
        ] {
            assert_eq!(builtin_prices_per_1m(prov, model), price, "{model}");
            assert_eq!(cache_read_multiplier(model), cache_read, "{model}");
        }
    }

    #[test]
    fn a_model_is_found_behind_a_namespace_and_between_boundaries() {
        for (model, price, cache_read) in [
            ("foo1/gemini-4-neon", (3.00, 15.00), 0.05),
            ("models/gemini-4-neon", (3.00, 15.00), 0.05),
            ("openai/gpt-5.4", (2.50, 15.00), 0.10),
            ("anthropic/claude-opus-5.6", (4.00, 20.00), 0.05),
            ("us.anthropic.claude-opus-5-5-v1:0", (4.00, 20.00), 0.05),
            ("claude-fable-5-20261201", (10.00, 50.00), 0.10),
            // 5.40 is not 5.4: it falls through to the plain gpt-5 row.
            ("openai/gpt-5.40", (1.25, 10.00), 0.10),
            ("foo1/custom", (2.50, 10.00), 0.10),
        ] {
            assert_eq!(builtin_prices_per_1m(Provider::OpenAi, model), price, "{model}");
            assert_eq!(cache_read_multiplier(model), cache_read, "{model}");
        }
    }

    #[test]
    fn an_answer_is_priced_as_the_listed_model_that_gave_it() {
        assert_eq!(billing_model("production", "claude-opus-5-5"), "claude-opus-5-5");
        assert_eq!(billing_model("claude-opus-5-5", "m"), "claude-opus-5-5");
        assert_eq!(billing_model("claude-opus-5-5", ""), "claude-opus-5-5");
    }

    #[test]
    fn measured_ask_usage_is_priced_at_current_rates() {
        for (model, input, output, cache_read, cache_write, micros) in [
            ("claude-opus-5-5", 235, 864, 58_504, 26_027, 160_056),
            ("claude-sonnet-5-5", 224, 1_370, 38_765, 23_486, 76_740),
            ("claude-sonnet-5-5", 322, 2_709, 245_347, 34_299, 138_016),
        ] {
            let usage = Usage {
                input_tokens: input,
                output_tokens: output,
                cache_read_tokens: cache_read,
                cache_write_tokens: cache_write,
                cost_micros: 0,
            };
            let (price_in, price_out) = builtin_prices_per_1m(Provider::Anthropic, model);
            assert_eq!(compute_cost_micros(Provider::Anthropic, model, &usage, price_in, price_out), micros, "{model}");
        }
    }

    fn cache_heavy_cost(model: &str, (price_in, price_out): (f64, f64)) -> u64 {
        let usage =
            Usage { input_tokens: 1_000, cache_read_tokens: 1_000_000, output_tokens: 1_000, ..Usage::default() };
        compute_cost_micros(Provider::Anthropic, model, &usage, price_in, price_out)
    }

    #[test]
    fn cache_reads_are_billed_at_the_models_own_rate() {
        let listed = |model| cache_heavy_cost(model, builtin_prices_per_1m(Provider::Anthropic, model));
        assert_eq!(listed("claude-opus-4-6"), 530_000);
        assert_eq!(listed("claude-opus-5-5"), 224_000);
        assert_eq!(listed("claude-opus-4-1"), 1_590_000);
    }

    #[test]
    fn a_hundred_thousand_cached_tokens_cost_the_models_listed_rate() {
        use Provider::{Anthropic, Gemini};
        for (prov, model, input_tokens, micros) in [
            (Anthropic, "claude-fable-5", 0, 100_000),
            (Anthropic, "claude-fable-5-1", 0, 25_000),
            (Anthropic, "claude-fable-5-2", 0, 20_000),
            (Gemini, "gemini-4-carbon", 100_000, 20_000),
        ] {
            let usage = Usage { input_tokens, cache_read_tokens: 100_000, ..Usage::default() };
            let (price_in, price_out) = builtin_prices_per_1m(prov, model);
            assert_eq!(compute_cost_micros(prov, model, &usage, price_in, price_out), micros, "{model}");
        }
    }

    #[test]
    fn cached_tokens_counted_inside_the_input_are_billed_once() {
        let usage = Usage { input_tokens: 1_000, cache_read_tokens: 600, ..Usage::default() };
        for (prov, model, micros) in
            [(Provider::OpenAi, "gpt-6.3-astra", 3_440), (Provider::Gemini, "gemini-4-neon", 1_290)]
        {
            let (price_in, price_out) = builtin_prices_per_1m(prov, model);
            assert_eq!(compute_cost_micros(prov, model, &usage, price_in, price_out), micros, "{model}");
        }
    }

    #[test]
    fn a_price_set_by_hand_keeps_the_models_cache_read_rate() {
        assert_eq!(cache_heavy_cost("claude-opus-5-5", (10.0, 20.0)), 530_000);
        assert_eq!(cache_heavy_cost("claude-opus-4-6", (10.0, 20.0)), 1_030_000);
        assert_eq!(cache_heavy_cost("claude-opus-5-5", (0.0, 0.0)), 0, "loopback is free");
    }
}
