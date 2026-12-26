// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RunSource, VersionLink, sourceHref } from "./RunSource";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const wrap = (ui: ReactElement) =>
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>);

describe("run source", () => {
  it("links to the exact version and shows the source that ran, with a newer-version note", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("?version=1")) {
        return Response.json({ item: { name: "aa_warn_book", version: 1, sha256: "abcdef1234567890", content: "ACTION v1" },
          versions: [{ version: 2, sha256: "x" }, { version: 1, sha256: "abcdef1234567890" }] });
      }
      return Response.json({ item: { name: "aa_warn_book", version: 2, sha256: "x", content: "ACTION v2" }, versions: [] });
    });
    wrap(<><VersionLink kind="book" name="aa_warn_book" version={1} /><RunSource kind="book" name="aa_warn_book" version={1} /></>);
    expect(screen.getByRole("link", { name: "aa_warn_book v1" })).toHaveAttribute("href", "#books/aa_warn_book/1");
    expect(sourceHref("flow", "fix_web", 3)).toBe("#flows/fix_web/3");
    expect(await screen.findByText(/Source \(v1 · sha256:abcdef123456\)/)).toBeInTheDocument();
    expect(await screen.findByTestId("run-source-newer")).toHaveTextContent("newer version exists (v2)");
    fireEvent.click(screen.getByText(/Source \(v1/));
    fireEvent.click(screen.getByRole("button", { name: "Show changes v1 → v2" }));
    expect(await screen.findByText("v1 → v2")).toBeInTheDocument();
  });

  it("says so when the version that ran no longer exists", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ error: "not found" }, { status: 404 }));
    wrap(<RunSource kind="flow" name="gone" version={4} />);
    expect(await screen.findByTestId("run-source-missing")).toHaveTextContent("Source of gone v4 is no longer available");
  });
});
