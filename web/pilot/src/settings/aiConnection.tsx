// SPDX-License-Identifier: AGPL-3.0-only

import { api, ApiError } from "../../../api/client";

export const providers = { anthropic: "Anthropic", openai: "OpenAI compatible", gemini: "Google Gemini" };
export type Provider = keyof typeof providers;
export type ProviderDefaults = Record<Provider, { model: string; base_url: string; models: string[] }>;
export type Target = { provider: Provider; base_url: string; api_key?: string; profile?: string };
export type ProbeResult = { ok: boolean; message: string; detail?: string };

export function failureReason(detail: string) {
  if (/HTTP (401|403)|invalid api key|unauthorized/i.test(detail)) return "Provider rejected authentication. Check the API key and access permissions.";
  if (/HTTP 404|model not found/i.test(detail)) return "Provider endpoint or model not found. Check the API base URL and model.";
  if (/HTTP 429/i.test(detail)) return "Provider limit reached. Check your quota or try again later.";
  if (/base_url|invalid url/i.test(detail)) return "Check the API base URL. Use HTTPS or a local address.";
  if (/api.key/i.test(detail)) return "Check the API key for this provider.";
  return "Could not connect. Check the API base URL, model and provider availability.";
}

export async function probeConnection(target: Target & { model: string }, dirty: boolean): Promise<ProbeResult> {
  try {
    const result = await api.post<{ provider: string; model: string; latency_ms: number; reply?: string }>(
      "/api/settings/llm/test", target,
    );
    return {
      ok: true,
      message: `Connected to ${result.provider} / ${result.model} · ${result.latency_ms} ms` +
        (result.reply ? ` · ${result.reply.slice(0, 80)}` : "") +
        (dirty ? " · Tested unsaved connection values." : " · Tested saved connection settings."),
    };
  } catch (e) {
    const status = e instanceof ApiError ? ` (HTTP ${e.status})` : "";
    const detail = `Connection test failed${status}: ${e instanceof Error ? e.message : "Unknown error"}`;
    return { ok: false, message: failureReason(detail), detail };
  }
}

export function ConnectionFeedback({ result }: { result: ProbeResult | null }) {
  if (!result) return null;
  if (result.ok) return <p role="status" className="text-xs break-words text-[var(--ok)]">{result.message}</p>;
  return (
    <div role="alert" className="space-y-1 text-xs">
      <p className="font-medium text-[var(--danger)]">{result.message}</p>
      <details>
        <summary className="cursor-pointer">Technical details</summary>
        <p className="mt-1 break-words text-[var(--text-secondary)]">{result.detail}</p>
      </details>
    </div>
  );
}
