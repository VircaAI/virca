// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import { ToastProvider } from "../../../components/ui/Toast";
import { VpilotsPage, type VpilotsResponse } from "./VpilotsPage";

const me = (permissions: string[]): MeResponse => ({
  username: "ada", role: "admin", roles: ["admin"], permissions, decide_max: "critical", csrf: "c", welcome_seen: true, vgent_port: 7800,
});

const data = (on = true): VpilotsResponse => ({
  ai_enabled: on,
  vpilots: [
    { name: "local", addr: "127.0.0.1:7802", fingerprint: "ab".repeat(32), ca_path: "", secret_set: true, enabled: true, sticky: 3,
      status: { ok: true, version: "0.1.0", running: 1, max_running: 8, ai_configured: true } },
    { name: "spare", addr: "https://10.0.0.5:7802", fingerprint: "", ca_path: "", secret_set: true, enabled: false, status: null },
  ],
});

function mount(perms: string[], on = true) {
  const calls: { url: string; method: string; body: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : null });
    if (url === "/api/vpilots") return Response.json(data(on));
    if (url === "/api/ai/enabled") return Response.json({ ai_enabled: false });
    if (url.endsWith("/test")) return Response.json({ ok: false, error: "connection refused" });
    return Response.json(data(on));
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={qc}><ToastProvider><VpilotsPage me={me(perms)} /></ToastProvider></QueryClientProvider>);
  return calls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("VPILOT instances", () => {
  it("lists VPILOTs with trust, secret state and live status, never a secret value", async () => {
    mount(["vpilot.manage"]);
    expect(await screen.findByText("127.0.0.1:7802")).toBeInTheDocument();
    expect(screen.getByText("v0.1.0")).toBeInTheDocument();
    expect(screen.getByText(/pinned abababab/)).toBeInTheDocument();
    expect(screen.getByText("pinned on first contact")).toBeInTheDocument();
    expect(screen.getAllByText("set")).toHaveLength(2);
    expect(screen.getByText("disabled")).toBeInTheDocument();
    expect(screen.getByTestId("sticky-local")).toHaveTextContent("3");
    expect(screen.getByTestId("sticky-spare")).toHaveTextContent("0");
  });

  it("turns AI off only after a confirm", async () => {
    const calls = mount(["vpilot.manage"]);
    fireEvent.click(await screen.findByRole("button", { name: "Turn AI off" }));
    const dialog = await screen.findByRole("dialog");
    expect(calls.some((c) => c.url === "/api/ai/enabled")).toBe(false);
    fireEvent.click(within(dialog).getByRole("button", { name: "Turn AI off" }));
    await waitFor(() => expect(calls.find((c) => c.url === "/api/ai/enabled")?.body).toEqual({ enabled: false }));
  });

  it("adds a VPILOT with a write-only secret, disables one and tests one", async () => {
    const calls = mount(["vpilot.manage"]);
    fireEvent.click(await screen.findByRole("button", { name: /Add VPILOT/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "gpu" } });
    fireEvent.change(screen.getByLabelText("Address"), { target: { value: "10.0.0.9:7802" } });
    fireEvent.change(screen.getByLabelText("Shared secret"), { target: { value: "s3cret-value-123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/vpilots/gpu" && c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.url === "/api/vpilots/gpu")?.body).toMatchObject({ addr: "10.0.0.9:7802", secret: "s3cret-value-123456" });
    const sw = screen.getByRole("switch", { name: "local enabled" });
    expect(sw).toHaveAttribute("aria-checked", "true");
    fireEvent.click(sw);
    // local has sticky sessions and is the last enabled one: confirm first, saying what it means.
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("same effect as removing it");
    expect(dialog).toHaveTextContent("3 conversations are kept on it now");
    expect(dialog).toHaveTextContent("It is the last enabled VPILOT");
    expect(calls.some((c) => c.url === "/api/vpilots/local")).toBe(false);
    fireEvent.click(within(dialog).getByRole("button", { name: "Turn off" }));
    await waitFor(() => expect(calls.find((c) => c.url === "/api/vpilots/local")?.body).toEqual({ addr: "127.0.0.1:7802", enabled: false }));
    fireEvent.click(screen.getAllByRole("button", { name: /Test/ })[1]);
    expect(await screen.findByText(/unreachable: connection refused/)).toBeInTheDocument();
  });

  it("turns a VPILOT on without a confirm", async () => {
    const calls = mount(["vpilot.manage"]);
    fireEvent.click(await screen.findByRole("switch", { name: "spare enabled" }));
    await waitFor(() => expect(calls.find((c) => c.url === "/api/vpilots/spare")?.body).toMatchObject({ enabled: true }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("shows read-only state without vpilot.manage", async () => {
    mount(["ai.harness.view"], false);
    expect(await screen.findByText("AI (LLM) off")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Turn AI/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Add VPILOT/ })).toBeNull();
  });
});
