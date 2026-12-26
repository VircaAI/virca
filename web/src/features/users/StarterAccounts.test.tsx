// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../components/ui/Toast";
import { StarterAccountsCard } from "./StarterAccountsCard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const ACCOUNTS = [
  { name: "superman", role: "supervisor", kind: "person", exists: false },
  { name: "operman", role: "operator", kind: "person", exists: false },
  { name: "aisuperman", role: "ai-supervisor", kind: "token", exists: false },
  { name: "aioperman", role: "ai-operator", kind: "token", exists: true },
  { name: "aisetman", role: "ai-setup", kind: "token", exists: false },
];

function mount(posts: unknown[]) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
    if (init?.method === "POST") {
      posts.push(JSON.parse(String(init.body)));
      return Response.json({ created: ["superman", "operman", "aisetman"], skipped: [], line: [], tokens: [{ name: "aisetman", token: "vmcp_abc" }] });
    }
    return Response.json({ accounts: ACCOUNTS });
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ToastProvider>
        <StarterAccountsCard />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("starter accounts", () => {
  it("lists only missing accounts, needs passwords for people, and reveals new tokens once", async () => {
    const posts: unknown[] = [];
    mount(posts);
    expect(await screen.findByText("Starter accounts")).toBeInTheDocument();
    expect(screen.queryByText("aioperman")).toBeNull();
    expect(screen.getByRole("link", { name: "Roles and permissions" })).toHaveAttribute("href", "#roles");
    const create = screen.getByRole("button", { name: "Create 4" });
    expect(create).toBeDisabled();
    // Skip aisuperman; one password for both people.
    fireEvent.click(screen.getByRole("checkbox", { name: /aisuperman/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Use the same password for both" }));
    fireEvent.change(screen.getByLabelText("Password for superman"), { target: { value: "1qaz2wsx" } });
    const go = screen.getByRole("button", { name: "Create 3" });
    expect(go).toBeEnabled();
    fireEvent.click(go);
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toEqual({ names: ["superman", "operman", "aisetman"], passwords: { superman: "1qaz2wsx", operman: "1qaz2wsx" } });
    expect(await screen.findByTestId("starter-tokens")).toHaveTextContent("vmcp_abc");
    expect(screen.getByRole("button", { name: "Copy aisetman token" })).toBeInTheDocument();
  });
});
