// SPDX-License-Identifier: AGPL-3.0-only

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { CardTitle } from "../ui/Card";
import { PageLayout } from "./PageLayout";

it.each(["workspace", "fluid", "dashboard", "docs", "settings"] as const)("renders %s", (archetype) => {
  render(<PageLayout archetype={archetype} data-testid="layout" />);
  const root = screen.getByTestId("layout");
  expect(root).toHaveAttribute("data-page-layout", archetype);
  if (archetype === "docs") expect(root).toHaveAttribute("data-docs-width", "default");
  if (archetype === "settings") expect(root).toHaveAttribute("data-settings-density", "form");
});

it.each([undefined, "Tabs"])("applies settings spacing to content with subnav %s", (subNav) => {
  const { container } = render(
    <PageLayout archetype="settings" className="space-y-4" subNav={subNav}>Body</PageLayout>,
  );
  expect(container.querySelector("[data-settings-content]")).toHaveClass("space-y-4");
  expect(container.querySelector("[data-page-layout]")).not.toHaveClass("space-y-4");
});

it("switches from a settings table to a wide document with late headings", async () => {
  const { rerender } = render(<PageLayout archetype="settings" subNav="Tabs" density="table" />);
  expect(screen.getByText("Tabs").parentElement).toHaveAttribute("data-settings-density", "table");
  rerender(<PageLayout archetype="docs" wide subNav="Topics"><CardTitle data-toc-ignore>Title</CardTitle></PageLayout>);
  expect(screen.getByText("Topics").parentElement).toHaveAttribute("data-docs-width", "wide");
  expect(screen.queryByRole("navigation")).toBeNull();
  rerender(<PageLayout archetype="docs" wide subNav="Topics">
    <CardTitle data-toc-ignore>Title</CardTitle><CardTitle id="intro">Intro</CardTitle>
    <h3>Two words</h3><h3>Two words</h3>
  </PageLayout>);
  await screen.findByRole("button", { name: "Intro" });
  const rail = screen.getByRole("navigation", { name: "On this page" });
  expect(rail).toHaveAttribute("data-docs-toc", "rail");
  expect(rail.previousElementSibling).toHaveAttribute("data-docs-content");
  expect(rail.parentElement).toHaveAttribute("data-docs-pair");
  expect(rail.parentElement?.parentElement).toHaveAttribute("data-docs-surface");
  expect(screen.getByRole("button", { name: "Intro" })).not.toHaveClass("ml-3");
  expect(screen.getAllByRole("button", { name: "Two words" })[0]).toHaveClass("ml-3");
  expect(screen.getAllByRole("button")).toHaveLength(3);
  expect(screen.getAllByRole("heading").map(h => h.id)).toEqual(["", "intro", "two-words", "two-words-2"]);
});

it("scrolls main without routing and tracks the last section at the bottom", async () => {
  const hash = location.hash;
  render(<main><PageLayout archetype="docs"><h2>First</h2><h3>Last</h3></PageLayout></main>);
  const main = screen.getByRole("main");
  main.scrollTo = vi.fn();
  Object.defineProperties(main, { scrollHeight: { value: 800 }, clientHeight: { value: 500 } });
  const last = screen.getByRole("button", { name: "Last" });
  const targetHeading = screen.getByRole("heading", { name: "Last" });
  targetHeading.getBoundingClientRect = () => new DOMRect(0, 420, 100, 20);
  fireEvent.click(last);
  expect(document.activeElement).toBe(targetHeading);
  expect(targetHeading).toHaveAttribute("tabindex", "-1");
  expect(main.scrollTo).toHaveBeenCalledWith(expect.objectContaining({ top: 400 }));
  expect(location.hash).toBe(hash);
  expect(last).toHaveAttribute("aria-current", "location");
  fireEvent.scroll(main);
  expect(screen.getByRole("button", { name: "First" })).toHaveAttribute("aria-current", "location");
  main.scrollTop = 300;
  fireEvent.scroll(main);
  await waitFor(() => expect(last).toHaveAttribute("aria-current", "location"));
});

it("keeps intermediate sections reachable when the last two headings cannot scroll to the top", () => {
  render(<main><PageLayout archetype="docs"><h2>First</h2><h3>Middle</h3><h3>Last</h3></PageLayout></main>);
  const main = screen.getByRole("main");
  main.scrollTo = vi.fn();
  Object.defineProperties(main, { scrollHeight: { value: 900 }, clientHeight: { value: 800 } });
  screen.getAllByRole("heading").forEach((heading, i) => {
    heading.getBoundingClientRect = () => new DOMRect(0, 20 + 300 * i - main.scrollTop, 100, 20);
  });
  const middle = screen.getByRole("button", { name: "Middle" });
  main.scrollTop = 60;
  fireEvent.scroll(main);
  expect(middle).toHaveAttribute("aria-current", "location");
  main.scrollTop = 100;
  fireEvent.scroll(main);
  expect(screen.getByRole("button", { name: "Last" })).toHaveAttribute("aria-current", "location");
  fireEvent.click(middle);
  expect(main.scrollTo).toHaveBeenCalledWith(expect.objectContaining({ top: 52 }));
});

it("reserves the rail while loading headings and omits it when disabled", async () => {
  const view = (title: string, toc = true) => (
    <PageLayout archetype="docs" toc={toc}>
      {title && <h3>{title}</h3>}
    </PageLayout>
  );
  const { container, rerender } = render(view(""));
  const pair = container.querySelector("[data-docs-pair]")!;
  expect(pair.lastElementChild).toHaveAttribute("aria-hidden", "true");
  expect(pair.lastElementChild).toHaveClass("virca-docs-toc");
  rerender(view("Details"));
  const rail = await screen.findByRole("navigation", { name: "On this page" });
  expect(pair.lastElementChild).toBe(rail);
  expect(screen.getByRole("button", { name: "Details" })).not.toHaveClass("ml-3");
  rerender(view(""));
  await waitFor(() => expect(pair.lastElementChild).toHaveAttribute("aria-hidden", "true"));
  rerender(view("Hidden", false));
  expect(pair.children).toHaveLength(1);
  expect(pair.firstElementChild).toHaveAttribute("data-docs-content");
});
