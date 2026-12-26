// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { StrictMode, useState } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LazyCodeEditor } from "../components/editor/LazyCodeEditor";
import { AppShell } from "../components/layout/AppShell";
import { PreloadRecovery } from "../components/layout/PreloadRecovery";
import { UI_CONTRACT } from "../contracts";

vi.mock("../features/fleet/HostsPage", () => { throw new Error("Missing route chunk"); });
vi.mock("../features/overview/OverviewPage", () => ({ OverviewPage: () => <div>Working overview</div> }));
vi.mock("../features/settings/core/GeneralPage", () => { throw new Error("Missing settings chunk"); });
vi.mock("../features/settings/core/LimitsPage", () => ({ LimitsPage: () => <div>Working limits</div> }));
vi.mock("../components/editor/CodeMirrorEditor", () => { throw new Error("Missing editor chunk"); });

beforeEach(() => {
  window.sessionStorage.clear();
  vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ events: [], unread: 0 }));
});

afterEach(() => {
  vi.restoreAllMocks();
  window.sessionStorage.clear();
});

function shell(hash: string) {
  window.history.replaceState(null, "", hash);
  const me = {
    username: "admin", role: "admin", roles: ["admin"], permissions: [...UI_CONTRACT.permissions],
    decide_max: "critical", csrf: "tok", welcome_seen: true, vgent_port: 7800,
  };
  render(
    <QueryClientProvider client={new QueryClient()}>
      <AppShell me={me} onLogout={vi.fn()} />
    </QueryClientProvider>,
    { onCaughtError: () => {} },
  );
}

it("isolates a rejected route and recovers via the sidebar", async () => {
  shell("#hosts");
  expect(await screen.findByText("Could not display this page")).toBeVisible();
  fireEvent.click(screen.getByRole("link", { name: "Overview" }));
  expect(await screen.findByText("Working overview")).toBeVisible();
});

it("keeps settings navigation mounted when a settings chunk rejects", async () => {
  shell("#settings/general");
  expect(await screen.findByText("Could not display this page")).toBeVisible();
  const nav = screen.getByRole("navigation", { name: "Settings navigation" });
  fireEvent.click(screen.getByRole("button", { name: "Action log limits" }));
  expect(await screen.findByText("Working limits")).toBeVisible();
  expect(nav).toBeInTheDocument();
});

function preloadError() {
  return fireEvent(window, new Event("vite:preloadError", { cancelable: true }));
}

it("reloads once across remounts and offers manual recovery on a second failure", () => {
  const reload = vi.fn();
  const page = render(<PreloadRecovery reload={reload} />);
  preloadError();
  expect(reload).toHaveBeenCalledTimes(1);
  page.unmount();
  render(<PreloadRecovery reload={reload} />);
  expect(preloadError()).toBe(false);
  expect(reload).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Reload" }));
  expect(reload).toHaveBeenCalledTimes(2);
});

it("keeps a rejected editor editable and protects its controlled draft until saved", async () => {
  const reload = vi.fn();
  function Editor() {
    const [value, setValue] = useState("draft");
    const [saved, setSaved] = useState("original");
    return (
      <>
        <LazyCodeEditor language="yaml" ariaLabel="Rules" value={value} onChange={setValue} dirty={value !== saved} />
        <button onClick={() => setSaved(value)}>Save {value}</button>
      </>
    );
  }
  render(<StrictMode><PreloadRecovery reload={reload} /><Editor /></StrictMode>, { onCaughtError: () => {} });
  expect(preloadError()).toBe(false);
  expect(screen.getByText(/Save your draft and reload/)).toBeVisible();
  const field = await screen.findByLabelText("Rules");
  expect(field).toHaveValue("draft");
  expect(screen.getByRole("button", { name: "Reload page" })).toBeVisible();
  fireEvent.change(field, { target: { value: "updated" } });
  preloadError();
  expect(field).toHaveValue("updated");
  expect(reload).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Save updated" }));
  preloadError();
  expect(reload).toHaveBeenCalledOnce();
});

it("preserves native forms until reset", () => {
  const reload = vi.fn();
  render(<><PreloadRecovery reload={reload} /><form aria-label="Draft"><input /></form></>);
  fireEvent.input(screen.getByRole("textbox"), { target: { value: "pending" } });
  preloadError();
  expect(reload).not.toHaveBeenCalled();
  expect(screen.getByRole("textbox")).toHaveValue("pending");
  fireEvent.reset(screen.getByRole("form"));
  preloadError();
  expect(reload).toHaveBeenCalledOnce();
});

it("avoids a reload loop if session storage is unavailable", () => {
  const reload = vi.fn();
  vi.spyOn(window, "sessionStorage", "get").mockImplementation(() => { throw new Error("Storage blocked"); });
  render(<PreloadRecovery reload={reload} />);
  expect(preloadError()).toBe(false);
  expect(reload).not.toHaveBeenCalled();
  expect(screen.getByRole("button", { name: "Reload" })).toBeVisible();
});
