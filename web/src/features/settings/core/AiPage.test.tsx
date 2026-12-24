// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../../components/ui/Toast";
import { AiPage } from "./AiPage";
import { ModelCombobox } from "./ModelCombobox";

const me = {
  username: "kim", role: "admin", roles: ["admin"], permissions: ["settings.manage", "view"],
  decide_max: "critical", csrf: "", welcome_seen: true, vgent_port: 7800,
};
const provider_defaults = {
  anthropic: { model: "claude", base_url: "https://anthropic.example" },
  gemini: { model: "flash", base_url: "https://gemini.example" },
  openai: { model: "local", base_url: "http://localhost:11434" },
};
const limits = {
  daily_max_tokens: 200, daily_max_cost_usd: 0.4, ask_max_turns: 20,
  ask_max_tokens: 100, ask_max_cost_usd: 0.15, max_calls_per_run: 50,
};
const settings = {
  ...limits, ...provider_defaults.openai, provider_defaults, provider: "openai",
  configured: true, can_edit: true, key_hint: "", ai_enabled: true, ask_configured: true, incident_configured: true,
  today_usage: { calls: 3, tokens: 125, cost_usd: 0.12, schedule_cost_usd: 0.03 },
  daily_schedule_share_pct: 10, price_input_per_1m: 1, price_output_per_1m: 2,
  max_tool_output_bytes: 4096, ask_wait_timeout_hours: 1,
};
const change = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

async function mount(overrides: Partial<typeof settings> & { shared_configured?: boolean; pilot_error?: string } = {}, schedules: unknown[] = []) {
  let data = { ...settings, ...overrides };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  const invalidate = vi.spyOn(qc, "invalidateQueries");
  const puts: Record<string, unknown>[] = [];
  const tests: Record<string, unknown>[] = [];
  const modelRequests: Record<string, unknown>[] = [];
  const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
    if (url === "/api/settings/llm/models") {
      modelRequests.push(JSON.parse(String(init?.body)));
      return modelRequests.length === 1
        ? Response.json({ models: ["live-mini", "local", "live-mini"] })
        : Response.json({ error: "LLM HTTP 401" }, { status: 502 });
    }
    if (url === "/api/ai/profiles") return Response.json({ profiles: [], routes: {}, can_edit: true });
    if (url === "/api/schedules") return Response.json({ schedules });
    if (url === "/api/settings/llm/test" && init?.method === "POST") {
      tests.push(JSON.parse(String(init.body)));
      return tests.length === 1
        ? Response.json({ provider: "anthropic", model: "custom", latency_ms: 81, reply: "OK" })
        : Response.json({ error: "LLM HTTP 401: upstream failed" }, { status: 502 });
    }
    if (url !== "/api/settings/llm") throw new Error("unexpected URL");
    if (init?.method === "PUT") {
      const body = JSON.parse(String(init.body));
      puts.push(body);
      if (body.api_key) return Response.json({ error: "save rejected" }, { status: 400 });
      data = body.remove_key ? { ...data, key_hint: "" } : { ...data, ...body };
    }
    return Response.json({
      ...data, provider_defaults: {
        ...provider_defaults, openai: { ...provider_defaults.openai, models: ["local", "suggested-mini"] },
      },
    });
  });
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider><main><AiPage me={me} /></main></ToastProvider>
    </QueryClientProvider>,
  );
  if (overrides.pilot_error) await screen.findByRole("alert");
  else await screen.findByLabelText("Provider");
  return {
    puts, tests, fetch, qc, invalidate, modelRequests,
    refresh: async () => {
      data = { ...data, today_usage: { ...data.today_usage, calls: 99 } };
      await act(async () => { await qc.refetchQueries(); });
      await screen.findByText(/99 calls/);
    },
  };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("AI settings", () => {
  it("without a reachable VPILOT shows the switch and why the settings are missing", async () => {
    await mount({ pilot_error: "ai unavailable: VPILOT is not reachable" });
    expect(screen.getByText(/VPILOT, which keeps the AI settings and runs AI work, is not reachable/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Provider")).not.toBeInTheDocument();
  });

  it("shows an unconfigured shared provider when only a custom profile is configured", async () => {
    await mount({ ...provider_defaults.anthropic, provider: "anthropic", configured: true, shared_configured: false });
    expect(screen.getByText("Saved · Anthropic · not configured")).toBeInTheDocument();
  });

  it("keeps model and URL per provider, clearing the secret and probe result on switch", async () => {
    const { tests, puts, fetch, qc } = await mount();
    expect(screen.getByText(/3 calls · 125 tokens · \$0.1200 total · \$0.0300 from schedules/)).toBeInTheDocument();
    change("Provider", "anthropic");
    expect(screen.getByLabelText("Model")).toHaveValue("claude");
    change("Model", "custom");
    change("API base URL", "https://custom.example");
    change("API key", "draft-only");
    click("Test connection");
    expect(await screen.findByText(/81 ms · OK/)).toBeInTheDocument();
    expect(screen.getByText(/Tested unsaved connection values/)).toBeInTheDocument();
    expect(tests).toEqual([{
      provider: "anthropic", model: "custom", base_url: "https://custom.example", api_key: "draft-only",
    }]);
    expect(screen.getByLabelText("API key")).toHaveValue("draft-only");
    expect(JSON.stringify(qc.getQueriesData({}))).not.toContain("draft-only");
    expect(fetch.mock.calls.every(([url]) => !String(url).includes("draft-only"))).toBe(true);
    change("Provider", "gemini");
    expect(screen.getByLabelText("API key")).toHaveValue("");
    expect(screen.queryByText(/81 ms/)).not.toBeInTheDocument();
    expect(screen.getByLabelText("API base URL")).toHaveValue(provider_defaults.gemini.base_url);
    click("Test connection");
    expect(await screen.findByRole("alert")).toHaveTextContent("Check the API key");
    expect(screen.getByText(/HTTP 502/).closest("details")).not.toHaveAttribute("open");
    expect(tests[1]).toEqual({ provider: "gemini", ...provider_defaults.gemini });
    change("Provider", "anthropic");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Model")).toHaveValue("custom");
    expect(screen.getByLabelText("API base URL")).toHaveValue("https://custom.example");
    expect(puts).toHaveLength(0);
  });

  it("probes provider defaults but leaves cleared overrides empty on save", async () => {
    const { puts, tests } = await mount({ model: "custom", base_url: "https://custom.example" });
    change("Model", "   ");
    change("API base URL", "");
    expect(screen.getByLabelText("Model")).toHaveAttribute("placeholder", provider_defaults.openai.model);
    expect(screen.getByLabelText("API base URL")).toHaveAttribute("placeholder", provider_defaults.openai.base_url);
    click("Test connection");
    await screen.findByText(/81 ms · OK/);
    expect(tests[0]).toEqual({ provider: "openai", ...provider_defaults.openai });
    click("Save");
    await screen.findByText("AI settings saved.");
    expect(puts[0]).toMatchObject({ model: "", base_url: "" });
  });

  it("preserves drafts across refetch and clears submitted secrets on errors", async () => {
    const { refresh, puts } = await mount();
    change("Model", "edited");
    change("API key", "draft-only");
    change("Daily max tokens", "123");
    await refresh();
    expect(screen.getByLabelText("API key")).toHaveValue("draft-only");
    click("Save");
    expect(await screen.findByRole("alert")).toHaveTextContent("save rejected");
    expect(puts[0]).toMatchObject({ model: "edited", api_key: "draft-only", daily_max_tokens: 123 });
    expect(screen.getByLabelText("API key")).toHaveValue("");
    expect(screen.getByLabelText("Model")).toHaveValue("edited");
  });

  it("sends only exposed limits and connection fields", async () => {
    const { puts, invalidate } = await mount();
    expect(screen.queryByText(/stored key/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Remove key")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Ask runner")).not.toBeInTheDocument();
    click("Save");
    await screen.findByText("AI settings saved.");
    expect(puts).toEqual([{ provider: "openai", ...provider_defaults.openai, ...limits }]);
    for (const queryKey of [["governance", "settings", "llm"], ["overview"], ["ask"]]) {
      expect(invalidate).toHaveBeenCalledWith({ queryKey });
    }
  });

  it("validates limits and confirms removal independently", async () => {
    const { puts } = await mount({ key_hint: "1234" });
    expect(screen.getByText(/stored key · …1234/)).toBeInTheDocument();
    for (const [label, max] of [["Max turns per Ask", 100], ["Max AI calls per run", 1000]] as const) {
      for (const value of [0, max + 1, 1.5]) {
        change(label, String(value));
        expect(screen.getByLabelText(label)).toBeInvalid();
        click("Save");
      }
      change(label, String(max));
      expect(screen.getByLabelText(label)).toBeValid();
    }
    click("Remove key");
    const dialog = await screen.findByRole("dialog");
    expect(puts).toHaveLength(0);
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove key" }));
    await screen.findByText("API key removed.");
    expect(puts).toEqual([{ remove_key: true }]);
    expect(screen.queryByText("Remove key")).not.toBeInTheDocument();
  });
  it("shows that the AI API is not configured and names affected AI schedules", async () => {
    await mount({ ask_configured: false, incident_configured: false }, [
      ...["a", "b", "c", "d"].map((name) => ({ name, kind: "ask", enabled: true })),
      { name: "ignored", kind: "ask", enabled: false }, { name: "book", kind: "book", enabled: true },
    ]);
    const warning = await screen.findByRole("alert");
    expect(warning).toHaveTextContent("AI API is not configured.");
    expect(warning).toHaveTextContent("New Ask requests are refused");
    expect(warning).toHaveTextContent("Incident AI actions fail");
    expect(await screen.findByText(/4 enabled AI schedules will fail/)).toBeInTheDocument();
    expect(warning).toHaveTextContent("a, b, c and 1 more");
  });

  it("turns AI off only after a confirm and back on, listing what fails while off", async () => {
    const { puts } = await mount();
    expect(screen.getByText("AI on")).toBeInTheDocument();
    click("Turn AI off");
    const dialog = await screen.findByRole("dialog");
    expect(puts).toHaveLength(0);
    fireEvent.click(within(dialog).getByRole("button", { name: "Turn AI off" }));
    await screen.findByText("AI turned off.");
    expect(puts).toEqual([{ ai_enabled: false }]);
    expect(screen.getByText("AI off")).toBeInTheDocument();
    expect(screen.getAllByRole("alert")[0]).toHaveTextContent("AI is off (disabled by admin)");
    expect(screen.getAllByRole("alert")[0]).toHaveTextContent("incident AI actions");
    click("Turn AI on");
    await screen.findByText("AI turned on.");
    expect(puts[1]).toEqual({ ai_enabled: true });
  });

  it("hides the AI switch from people who cannot edit settings", async () => {
    await mount({ can_edit: false });
    expect(screen.queryByRole("button", { name: "Turn AI off" })).not.toBeInTheDocument();
  });

  it("shows no AI warning when the API is configured", async () => {
    await mount();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByText(/handles Ask requests, AI schedules and incident AI actions/)).toBeInTheDocument();
  });

  it("tests saved values and requires consent before replacing a provider with a stored key", async () => {
    const { puts } = await mount({ key_hint: "1234" });
    click("Test connection");
    await screen.findByText(/Tested saved connection settings/);
    change("Provider", "gemini");
    expect(screen.getByText(/Saved · OpenAI compatible/)).toBeInTheDocument();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("will remove the stored OpenAI compatible API key");
    click("Save");
    await screen.findByRole("dialog");
    expect(puts).toHaveLength(0);
    click("Cancel");
    expect(puts).toHaveLength(0);
    click("Save");
    click("Switch and remove key");
    await screen.findByText("AI settings saved.");
    expect(puts[0]).toMatchObject({ provider: "gemini" });
  });
});

describe("Model combobox", () => {
  it("keeps a standalone picker in a named region outside the app shell", () => {
    const defaults = { ...provider_defaults.openai, models: ["local"] };
    render(<ModelCombobox id="standalone-model" value="local" onChange={vi.fn()} defaults={defaults}
      target={{ provider: "openai", base_url: defaults.base_url }} />);
    click("Show models");
    const region = screen.getByRole("region", { name: "Available models" });
    expect(region.parentElement).toBe(document.body);
    expect(within(region).getByRole("listbox")).toHaveStyle({ position: "fixed" });
  });

  it("wraps options, exposes the active descendant and leaves Tab and IME to the input", async () => {
    const { puts } = await mount();
    const input = screen.getByRole("combobox", { name: "Model" });
    expect(input).toHaveAttribute("autocomplete", "off");
    expect(input).toHaveAttribute("aria-autocomplete", "list");
    expect(input).toHaveAttribute("aria-expanded", "false");
    expect(input).not.toHaveAttribute("aria-controls");
    expect(input).not.toHaveAttribute("aria-activedescendant");
    click("Show models");
    expect(input).toHaveFocus();
    const list = screen.getByRole("listbox", { name: "Available models" });
    expect(list.parentElement).toBe(screen.getByRole("main"));
    expect(list).toHaveStyle({ position: "fixed" });
    expect(input).toHaveAttribute("aria-controls", list.id);
    expect(input).toHaveAttribute("aria-expanded", "true");
    const [first, last] = within(list).getAllByRole("option");
    expect(first).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(input, { key: "ArrowUp" });
    expect(input).toHaveAttribute("aria-activedescendant", last.id);
    fireEvent.keyDown(input, { key: "ArrowDown" });
    expect(input).toHaveAttribute("aria-activedescendant", first.id);
    fireEvent.keyDown(input, { key: "ArrowUp" });
    expect(input).toHaveAttribute("aria-activedescendant", last.id);
    expect(fireEvent.keyDown(input, { key: "Enter", isComposing: true })).toBe(true);
    expect(input).toHaveValue("local");
    expect(fireEvent.keyDown(input, { key: "Tab" })).toBe(true);
    expect(input).not.toHaveAttribute("aria-controls");
    expect(input).not.toHaveAttribute("aria-activedescendant");
    expect(screen.queryByRole("listbox")).toBeNull();
    change("Model", "custom-value");
    expect(fireEvent.keyDown(input, { key: "Enter" })).toBe(false);
    expect(input).toHaveValue("custom-value");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(puts).toHaveLength(0);
  });

  it("dismisses on outside pointer or focus and blocks portalled options when disabled", async () => {
    await mount();
    const input = screen.getByLabelText("Model");
    const outside = screen.getByLabelText("Provider");
    click("Show models");
    const option = screen.getByRole("option", { name: "suggested-mini" });
    fireEvent.pointerDown(option);
    expect(fireEvent.mouseDown(option)).toBe(false);
    fireEvent.click(option);
    expect(input).toHaveValue("suggested-mini");
    expect(input).toHaveFocus();
    click("Show models");
    fireEvent.pointerDown(outside);
    expect(screen.queryByRole("listbox")).toBeNull();
    click("Show models");
    fireEvent.focusIn(outside);
    expect(screen.queryByRole("listbox")).toBeNull();
    click("Show models");
    const local = screen.getByRole("option", { name: "local" });
    const fieldset = input.closest("fieldset")!;
    fieldset.disabled = true;
    fireEvent.click(local);
    expect(input).toHaveValue("suggested-mini");
    expect(screen.queryByRole("listbox")).toBeNull();
    fieldset.disabled = false;
    click("Show models");
    await act(async () => { fieldset.disabled = true; });
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("closes once its anchor scrolls out of the page, but not while the options scroll", async () => {
    await mount();
    const input = screen.getByLabelText("Model");
    const main = screen.getByRole("main");
    main.style.overflowY = "auto";
    const box = (top: number, height: number) => DOMRect.fromRect({ x: 0, y: top, width: 400, height });
    const rects = new Map([[main, box(64, 536)], [input.parentElement!, box(300, 36)]]);
    const measure = Element.prototype.getBoundingClientRect;
    vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
      return rects.get(this as HTMLElement) ?? measure.call(this);
    });
    click("Show models");
    const list = screen.getByRole("listbox");
    fireEvent.scroll(main);
    expect(list).toHaveStyle({ top: "340px" });
    rects.set(input.parentElement!, box(20, 36));
    fireEvent.scroll(list);
    expect(screen.getByRole("listbox")).toBe(list);
    expect(list).toHaveStyle({ top: "340px" });
    fireEvent.scroll(main);
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(input).toHaveAttribute("aria-expanded", "false");
    expect(input).toHaveValue("local");
  });

  it.each([["dialog", "absolute"], ["main", "fixed"]])(
    "is out of flow inside %s before its anchor is first measured",
    (host, position) => {
      const models = Array.from({ length: 28 }, (_, i) => `model-${i}`);
      const defaults = { ...provider_defaults.openai, model: models[0], models };
      const picker = <div style={{ overflowY: "hidden" }}>
        <ModelCombobox id="profile-model" value={models[0]} onChange={vi.fn()} defaults={defaults}
          target={{ provider: "openai", base_url: defaults.base_url }} />
      </div>;
      render(host === "dialog" ? <dialog open>{picker}</dialog> : <main>{picker}</main>);
      const input = screen.getByRole("combobox");
      const anchor = input.parentElement!;
      const box = (top: number, bottom: number) => DOMRect.fromRect({ x: 0, y: top, width: 400, height: bottom - top });
      const placement = () => {
        const list = document.getElementById("profile-model-list");
        return list && (list.style.position || /\b(absolute|fixed)\b/.exec(list.className)?.[1] || "static");
      };
      const seen: (string | null)[] = [];
      const measure = Element.prototype.getBoundingClientRect;
      vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
        if (this === anchor) {
          seen.push(placement());
          return box(262, 298);
        }
        // A static list would take flex height from the clipping form, as in the dialog.
        if (this === anchor.parentElement!.parentElement) return box(64, placement() === "static" ? 223 : 555);
        return measure.call(this);
      });
      click("Show models");
      expect(seen[0]).toBe(position);
      const list = screen.getByRole("listbox");
      expect(list).toHaveStyle({ position });
      fireEvent.keyDown(input, { key: "ArrowDown" });
      expect(input).toHaveAttribute("aria-activedescendant", within(list).getAllByRole("option")[0].id);
      expect(fireEvent.keyDown(input, { key: "Escape" })).toBe(false);
      expect(screen.queryByRole("listbox")).toBeNull();
      expect(input).toHaveFocus();
      expect(fireEvent.keyDown(input, { key: "Escape" })).toBe(true);
    },
  );

  it("filters suggested IDs, navigates with the keyboard and accepts custom IDs", async () => {
    const { puts } = await mount();
    const input = screen.getByLabelText("Model");
    click("Show models");
    fireEvent.click(screen.getByRole("option", { name: "suggested-mini" }));
    expect(input).toHaveValue("suggested-mini");
    change("Model", "MINI");
    expect(screen.queryByRole("option", { name: "local" })).toBeNull();
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(input).toHaveValue("suggested-mini");
    change("Model", "custom-v2");
    expect(screen.getByText(/custom model ID/)).toBeInTheDocument();
    fireEvent.keyDown(input, { key: "Escape" });
    expect(screen.queryByRole("listbox")).toBeNull();
    click("Save");
    await screen.findByText("AI settings saved.");
    expect(puts[0].model).toBe("custom-v2");
  });

  it.each([["Provider", "gemini"], ["API base URL", "https://example.test"]])(
    "loads and deduplicates live results, clears on %s change and preserves typed values on errors",
    async (field, value) => {
      const { modelRequests } = await mount();
      change("API key", "draft-only");
      click("Fetch models");
      await screen.findByText("Loaded 2 models from provider");
      expect(modelRequests[0]).toEqual({ provider: "openai", base_url: provider_defaults.openai.base_url, api_key: "draft-only" });
      click("Show models");
      expect(screen.getByText("From provider (2)")).toBeInTheDocument();
      expect(screen.getAllByRole("option", { name: "local" })).toHaveLength(1);
      fireEvent.click(screen.getByRole("option", { name: "live-mini" }));
      change(field, value);
      click("Show models");
      expect(screen.queryByText("From provider (2)")).toBeNull();
      expect(screen.queryByRole("option", { name: "live-mini" })).toBeNull();
      change("Model", "manual-model");
      click("Fetch models");
      expect(await screen.findByRole("alert")).toHaveTextContent("Check the API key");
      expect(screen.getByLabelText("Model")).toHaveValue("manual-model");
    },
  );
});
