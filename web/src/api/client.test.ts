// SPDX-License-Identifier: AGPL-3.0-only

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, setCsrfToken, setUnauthorizedHandler } from "./client";

describe("api client boundary", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    setCsrfToken("");
    setUnauthorizedHandler(null);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("omits x-csrf-token on GET and uses same-origin credentials", async () => {
    setCsrfToken("tok-123");
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const out = await api.get<{ ok: boolean }>("/api/overview");
    expect(out).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0];
    expect(init?.credentials).toBe("same-origin");
    expect((init?.headers as Record<string, string>)["x-csrf-token"]).toBeUndefined();
  });

  it("attaches x-csrf-token on POST, PUT, and DELETE mutations", async () => {
    setCsrfToken("csrf-xyz");
    for (const [method, call] of [
      ["POST", () => api.post("/api/test", { a: 1 })],
      ["PUT", () => api.put("/api/test", { a: 2 })],
      ["DELETE", () => api.del("/api/test")],
    ] as const) {
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ done: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
      await call();
      const [, init] = fetchMock.mock.calls.at(-1)!;
      expect(init?.method).toBe(method);
      expect((init?.headers as Record<string, string>)["x-csrf-token"]).toBe("csrf-xyz");
    }
  });

  it("invokes unauthorized callback on 401 and throws ApiError with parsed JSON error", async () => {
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "login required" }), {
        status: 401,
        headers: { "content-type": "application/json" },
      }),
    );

    await expect(api.get("/api/me")).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      message: "login required",
    });
    expect(onUnauth).toHaveBeenCalledTimes(1);
  });

  it("does not invoke unauthorized callback when suppressUnauthorized is set", async () => {
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "login required" }), {
        status: 401,
        headers: { "content-type": "application/json" },
      }),
    );

    await expect(api.get("/api/me", { suppressUnauthorized: true })).rejects.toBeInstanceOf(ApiError);
    expect(onUnauth).not.toHaveBeenCalled();
  });

  it("reads /legal/* as text with getText()", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response("GNU AFFERO GENERAL PUBLIC LICENSE", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8" },
      }),
    );
    await expect(api.getText("/legal/LICENSE")).resolves.toBe("GNU AFFERO GENERAL PUBLIC LICENSE");
    expect(fetchMock.mock.calls[0][0]).toBe("/legal/LICENSE");
  });

  it("rejects an HTTP 200 HTML page on a JSON endpoint", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response("<!doctype html><title>Bad gateway</title>", {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
      }),
    );
    await expect(api.get("/api/hosts")).rejects.toMatchObject({
      name: "ApiError",
      status: 200,
      message: "Expected JSON from /api/hosts but got text/html",
    });
  });

  it("accepts only a JSON media type, not one that merely starts with json", async () => {
    for (const ct of ["application/json-seq", "application/json-patch", "application/json.foo"]) {
      fetchMock.mockResolvedValueOnce(new Response("{}", { status: 200, headers: { "content-type": ct } }));
      await expect(api.get("/api/hosts")).rejects.toMatchObject({
        name: "ApiError",
        message: `Expected JSON from /api/hosts but got ${ct}`,
      });
    }
    for (const ct of ["application/json", "application/json; charset=utf-8", "application/problem+json; charset=utf-8"]) {
      fetchMock.mockResolvedValueOnce(new Response('{"ok":true}', { status: 200, headers: { "content-type": ct } }));
      await expect(api.get("/api/hosts")).resolves.toEqual({ ok: true });
    }
  });

  it("rejects malformed JSON and accepts empty success bodies", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response("{not json", { status: 200, headers: { "content-type": "application/json" } }),
    );
    await expect(api.get("/api/hosts")).rejects.toMatchObject({ message: "Malformed JSON from /api/hosts" });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 201 }));
    await expect(api.post("/api/users", { username: "x" })).resolves.toBeUndefined();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(api.del("/api/hosts/x")).resolves.toBeUndefined();
  });
});
