// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { NotificationBell } from "./NotificationBell";

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("NotificationBell", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows unread badge and marks feed read when opened", async () => {
    const feed = {
      events: [{ id: 10, kind: "approval", level: "warning", title: "Run needs approval", link: "#approvals/1", ms: Date.now() }],
      unread: 2,
      read_upto: 8,
      next_since: 10,
    };
    fetchMock
      .mockResolvedValueOnce(jsonRes(feed))
      .mockResolvedValueOnce(jsonRes(feed))
      .mockResolvedValueOnce(jsonRes({ ok: true }));

    const me: MeResponse = {
      username: "admin",
      role: "admin",
      roles: ["admin"],
      permissions: ["notify.self"],
      decide_max: "critical",
      csrf: "tok",
      welcome_seen: true, vgent_port: 7800,
    };
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <NotificationBell me={me} />
      </QueryClientProvider>,
    );

    expect(await screen.findByTestId("bell-unread")).toHaveTextContent("2");
    fireEvent.click(screen.getByRole("button", { name: "Notifications, 2 unread" }));
    expect(await screen.findByText("Run needs approval")).toBeInTheDocument();
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([u, init]) => u === "/api/me/feed/read" && init?.method === "POST")).toBe(true);
    });
    expect(await screen.findByRole("button", { name: "Notifications" })).toBeInTheDocument();
    expect(screen.queryByTestId("bell-unread")).toBeNull();
  });

  it("renders nothing when notify.self permission is absent", () => {
    const me: MeResponse = {
      username: "viewer",
      role: "viewer",
      roles: ["viewer"],
      permissions: ["view"],
      decide_max: "low",
      csrf: "tok",
      welcome_seen: true, vgent_port: 7800,
    };
    const qc = new QueryClient();
    const { container } = render(
      <QueryClientProvider client={qc}>
        <NotificationBell me={me} />
      </QueryClientProvider>,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
