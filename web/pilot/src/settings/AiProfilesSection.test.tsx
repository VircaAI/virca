// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../../src/components/ui/Toast";
import { AiProfilesSection } from "./AiProfilesSection";

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

function renderWithProviders(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={client}><ToastProvider>{ui}</ToastProvider></QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("AI profiles and routing", () => {
  const shared = {
    provider: "openai" as const, key_hint: "1234", base_url: "https://ai.example",
    provider_defaults: {
      openai: { base_url: "https://ai.example", model: "gpt-5", models: ["gpt-5", "gpt-5-mini"] },
      anthropic: { base_url: "https://a.example", model: "opus", models: ["opus"] },
      gemini: { base_url: "https://g.example", model: "pro", models: ["pro"] },
    },
  };

  function mount(canEdit = true) {
    const profiles = new Map<string, Record<string, unknown>>();
    let pinned = "";
    const list = () => ({
      can_edit: canEdit,
      profiles: [...profiles.values()],
      routes: {
        book_ai: {
          configured: pinned, default_tier: "fast", effective_profile: pinned || "default",
          effective_provider: "openai", effective_model: profiles.get(pinned)?.model ?? "shared-model",
          effective_configured: true,
        },
      },
    });
    const requests: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      const path = String(url);
      const name = path.split("/").pop()!;
      const body = JSON.parse(String(init?.body ?? "{}"));
      requests.push({ path, body });
      if (path.endsWith("/test")) return jsonResponse({ ...body, latency_ms: 21 });
      if (path.endsWith("/models")) return jsonResponse({ models: ["live-test"] });
      if (path.endsWith("/routes")) pinned = body.book_ai;
      else if (init?.method === "PUT") {
        profiles.set(name, { ...body, name, key_hint: "", inherits_default_key: true, configured: true });
        return jsonResponse(profiles.get(name));
      } else if (init?.method === "DELETE") {
        profiles.delete(name);
        if (pinned === name) pinned = "";
        return jsonResponse({ deleted: true });
      }
      return jsonResponse(list());
    });
    renderWithProviders(<AiProfilesSection shared={shared} />);
    return requests;
  }

  it("keeps the list in the profile dialog and dismisses only the list on Escape", async () => {
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Add profile" }));
    const dialog = await screen.findByRole("dialog");
    const input = within(dialog).getByRole("combobox", { name: "Model" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Show models" }));
    expect(within(dialog).getByRole("listbox").parentElement).toBe(dialog);
    fireEvent.keyDown(input, { key: "ArrowUp" });
    expect(input).toHaveAttribute("aria-activedescendant", within(dialog).getByRole("option", { name: "gpt-5-mini" }).id);
    expect(fireEvent.keyDown(input, { key: "Escape" })).toBe(false);
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(input).toHaveFocus();
    expect(dialog).toHaveAttribute("open");
    fireEvent.keyDown(input, { key: "ArrowUp" });
    expect(fireEvent.keyDown(input, { key: "Enter" })).toBe(false);
    expect(input).toHaveValue("gpt-5-mini");
    expect(dialog).toHaveAttribute("open");
  });

  it.each(["default", "Default"])("reserves the shared profile name %s", async (name) => {
    const requests = mount();
    fireEvent.click(await screen.findByRole("button", { name: "Add profile" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    expect(screen.getByText(/"default" is reserved for the shared provider/)).toBeInTheDocument();
    expect(requests.map((request) => request.path)).not.toContain(`/api/profiles/${name}`);
  });

  it("creates both tiers, tests a saved profile, edits, pins and deletes it", async () => {
    const requests = mount();
    const click = async (name: string) => fireEvent.click(await screen.findByRole("button", { name }));
    for (const tier of ["fast", "strong"]) {
      await click(tier === "fast" ? "Add Fast profile" : "Add Strong profile");
      expect(screen.getByLabelText("Name")).toHaveValue(tier);
      expect(screen.getByLabelText("Tier")).toHaveValue(tier);
      expect(screen.getByLabelText("Model")).toHaveValue(tier === "fast" ? "gpt-5-mini" : "gpt-5");
      await click("Save profile");
      await screen.findByRole("button", { name: "Edit " + tier });
    }
    expect(screen.getAllByText("Inherits shared key")).toHaveLength(2);
    await click("Edit strong");
    expect(screen.getByLabelText("Name")).toHaveAttribute("readonly");
    await click("Fetch models");
    await screen.findByText("Loaded 1 models from provider");
    fireEvent.change(screen.getByLabelText("Model"), { target: { value: "new-strong" } });
    await click("Test connection");
    await screen.findByText(/21 ms/);
    for (const action of ["models", "test"]) {
      expect(requests.find((r) => r.path === "/api/settings/" + action)?.body)
        .toMatchObject({ profile: "strong", provider: "openai", base_url: shared.base_url });
    }
    await click("Save profile");
    await screen.findByText("openai / new-strong");
    const route = screen.getByLabelText("ActionBook ai_ask / ai_struct");
    fireEvent.change(route, { target: { value: "strong" } });
    await click("Reset");
    expect(route).toHaveValue("");
    fireEvent.change(route, { target: { value: "strong" } });
    await click("Save routing");
    await screen.findByText("Routing saved.");
    expect(route.closest("div")?.nextElementSibling).toHaveTextContent("strong · openai / new-strong");
    await click("Delete strong");
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByText(/revert to Auto/)).toBeInTheDocument();
    expect(dialog.getByText("ActionBook ai_ask / ai_struct")).toBeInTheDocument();
    await click("Delete profile");
    await screen.findByText("Profile deleted.");
    expect(route).toHaveValue("");
  });

  it("keeps routing read-only when can_edit is false", async () => {
    mount(false);
    expect(await screen.findByLabelText("ActionBook ai_ask / ai_struct")).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Add|Save/ })).toBeNull();
  });
});
