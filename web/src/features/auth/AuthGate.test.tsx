// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { AuthGate } from "./AuthGate";

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderWithQuery(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe("AuthGate", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    window.location.hash = "";
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders setup form with code field when code_required is true", async () => {
    fetchMock.mockResolvedValueOnce(jsonRes({ needs_setup: true, code_required: true, min_password_length: 8 }));

    renderWithQuery(<AuthGate>{() => <div>authed</div>}</AuthGate>);

    expect(await screen.findByText("Create the first admin")).toBeInTheDocument();
    expect(screen.getByLabelText(/Setup code/i)).toBeInTheDocument();
  });

  it("redirects to #help/start and marks welcome_seen on first login", async () => {
    fetchMock
      .mockResolvedValueOnce(jsonRes({ needs_setup: false }))
      .mockResolvedValueOnce(jsonRes({ error: "login required" }, 401))
      .mockResolvedValueOnce(
        jsonRes({
          username: "admin",
          role: "admin",
          roles: ["admin"],
          permissions: ["view"],
          level: "critical",
          csrf: "csrf-1",
          welcome_seen: false,
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    renderWithQuery(<AuthGate>{({ me }) => <div data-testid="authed">{me.username}</div>}</AuthGate>);

    expect(await screen.findByText("Sign in to VIRCA")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "secret123" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByTestId("authed")).toHaveTextContent("admin");
    await waitFor(() => {
      expect(window.location.hash).toBe("#help/start");
    });
    expect(fetchMock.mock.calls.some(([url]) => url === "/api/me/welcome-seen")).toBe(true);
  });

  it("returns to login form when a subsequent request returns 401", async () => {
    fetchMock
      .mockResolvedValueOnce(jsonRes({ needs_setup: false }))
      .mockResolvedValueOnce(
        jsonRes({
          username: "admin",
          role: "admin",
          roles: ["admin"],
          permissions: ["view"],
          level: "critical",
          csrf: "csrf-2",
          welcome_seen: true,
        }),
      )
      .mockResolvedValueOnce(jsonRes({ error: "login required" }, 401));

    renderWithQuery(<AuthGate>{({ me }) => <div data-testid="authed">{me.username}</div>}</AuthGate>);

    expect(await screen.findByTestId("authed")).toBeInTheDocument();
    await act(async () => {
      await expect(api.get("/api/hosts")).rejects.toThrow("login required");
    });
    expect(await screen.findByText("Sign in to VIRCA")).toBeInTheDocument();
    expect(screen.getByText(/Session ended/i)).toBeInTheDocument();
  });

  /** Signs out against a server that answers `logout`, and returns the page loads that followed. */
  async function signOut(logout: Response) {
    const assign = vi.fn();
    // jsdom does not let a test replace location.assign itself.
    vi.stubGlobal("location", { hash: "#overview", pathname: "/", search: "", assign });
    fetchMock
      .mockResolvedValueOnce(jsonRes({ needs_setup: false }))
      .mockResolvedValueOnce(jsonRes({ username: "admin", csrf: "csrf-3", welcome_seen: true }))
      .mockResolvedValueOnce(logout);
    renderWithQuery(<AuthGate>{({ onLogout }) => <button onClick={() => void onLogout()}>Sign out</button>}</AuthGate>);
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("Sign in to VIRCA")).toBeInTheDocument();
    return assign.mock.calls;
  }

  it("loads the signed-out path the server names after sign-out", async () => {
    expect(await signOut(jsonRes({ signed_out_path: "/start" }))).toEqual([["/start"]]);
  });

  it("stays on the sign-in form when sign-out names no path", async () => {
    expect(await signOut(new Response(null, { status: 204 }))).toEqual([]);
  });

  it.each(["", "start", "//evil.example", "/\\evil.example", "/\t/evil.example", "https://evil.example", 7])(
    "ignores the signed-out path %j",
    async (path) => {
      expect(await signOut(jsonRes({ signed_out_path: path }))).toEqual([]);
    },
  );

  it("checks setup before an encoded invite, redeems once and clears the hash before signing in", async () => {
    window.history.replaceState(null, "", "#invite/a%2Fb%252Fc");
    const calls: string[] = [];
    let loginHash = "";
    fetchMock.mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push(init?.method + " " + url);
      if (url === "/api/setup") return jsonRes({ needs_setup: false });
      if (url === "/api/invite/a%2Fb%252Fc")
        return jsonRes(
          init?.method === "POST"
            ? { ok: true, username: "new-user" }
            : { username: "new-user", min_password_length: 8 },
        );
      if (url === "/api/login") {
        loginHash = location.hash;
        return jsonRes({ username: "new-user", welcome_seen: false, csrf: "test" });
      }
      return new Response(null, { status: 204 });
    });
    renderWithQuery(<AuthGate>{({ me }) => <div>{me.username}</div>}</AuthGate>);
    const pw = await screen.findByLabelText("New password");
    const again = screen.getByLabelText("Confirm password");
    const submit = screen.getByText("Set password & sign in");
    fireEvent.change(pw, { target: { value: "test-value" } });
    fireEvent.change(again, { target: { value: "test-different" } });
    fireEvent.click(submit);
    expect(screen.getByText("Passwords do not match")).toBeInTheDocument();
    expect(calls).toEqual(["GET /api/setup", "GET /api/invite/a%2Fb%252Fc"]);
    fireEvent.change(again, { target: { value: "test-value" } });
    fireEvent.click(submit);
    await waitFor(() => expect(location.hash).toBe("#help/start"));
    expect(loginHash).toBe("");
    expect(calls.slice(2)).toEqual(["POST /api/invite/a%2Fb%252Fc", "POST /api/login", "POST /api/me/welcome-seen"]);
    expect(JSON.parse(String(fetchMock.mock.calls[2][1]?.body))).toEqual({ password: "test-value" });
    expect(JSON.parse(String(fetchMock.mock.calls[3][1]?.body))).toEqual({
      username: "new-user",
      password: "test-value",
    });
  });
  it("handles a new invite while signed in and lets an expired invite return to sign in", async () => {
    fetchMock
      .mockResolvedValueOnce(jsonRes({ needs_setup: false }))
      .mockResolvedValueOnce(jsonRes({ username: "prior", welcome_seen: true }))
      .mockResolvedValueOnce(jsonRes({ needs_setup: false }))
      .mockResolvedValueOnce(jsonRes({ error: "Already used" }, 404))
      .mockResolvedValueOnce(jsonRes({ needs_setup: false }))
      .mockResolvedValueOnce(jsonRes({ error: "Signed out" }, 401));
    renderWithQuery(<AuthGate>{({ me }) => <div>{me.username}</div>}</AuthGate>);
    await screen.findByText("prior");
    window.location.hash = "#invite/used";
    expect(await screen.findByText("Invite link unavailable")).toBeInTheDocument();
    expect(screen.getByText("Already used")).toBeInTheDocument();
    expect(screen.queryByText("prior")).toBeNull();
    fireEvent.click(screen.getByText("Go to sign in"));
    await screen.findByText("Sign in to VIRCA");
    expect(location.hash).toBe("");
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      "/api/setup",
      "/api/me",
      "/api/setup",
      "/api/invite/used",
      "/api/setup",
      "/api/me",
    ]);
  });
  it("keeps initial admin setup ahead of invitation redemption", async () => {
    window.history.replaceState(null, "", "#invite/test");
    fetchMock.mockResolvedValueOnce(jsonRes({ needs_setup: true, min_password_length: 10 }));
    renderWithQuery(<AuthGate>{() => null}</AuthGate>);
    await screen.findByText("Create the first admin");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
