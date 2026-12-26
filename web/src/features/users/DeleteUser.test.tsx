// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../components/ui/Toast";
import { DeleteUserDialog } from "./DeleteUserDialog";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function mount(blockers: { what: string; href: string }[], deletes: string[]) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    if (init?.method === "DELETE") {
      deletes.push(String(input));
      return Response.json({ deleted: "temp" });
    }
    return Response.json({ blockers });
  });
  const onClose = vi.fn();
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ToastProvider>
        <DeleteUserDialog username="temp" onClose={onClose} />
      </ToastProvider>
    </QueryClientProvider>,
  );
  return onClose;
}

describe("deleting a user", () => {
  it("lists what blocks the delete with links and keeps Delete disabled", async () => {
    mount([{ what: "upper approver of operman", href: "#chain" }], []);
    expect(await screen.findByRole("link", { name: "upper approver of operman" })).toHaveAttribute("href", "#chain");
    expect(screen.getByRole("button", { name: "Delete user" })).toBeDisabled();
  });

  it("deletes a user nothing depends on", async () => {
    const deletes: string[] = [];
    const onClose = mount([], deletes);
    const btn = await screen.findByRole("button", { name: "Delete user" });
    await waitFor(() => expect(btn).toBeEnabled());
    fireEvent.click(btn);
    await waitFor(() => expect(deletes).toEqual(["/api/users/temp"]));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });
});
