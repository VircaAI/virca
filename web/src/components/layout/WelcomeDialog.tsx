// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";
import { Button } from "../ui/Button";

const HIDE_KEY = "virca.welcome.hidden";
const PENDING_KEY = "virca.welcome.pending";

function read(store: () => Storage, key: string): boolean {
  try {
    return store().getItem(key) === "1";
  } catch {
    return false;
  }
}

function write(store: () => Storage, key: string) {
  try {
    store().setItem(key, "1");
  } catch {
    // Storage may be blocked; the dialog then shows again next time.
  }
}

const STEPS: [string, string][] = [
  ["VSERV", "The server you are looking at. It keeps books, flows, schedules, approvals and every run's record."],
  ["VGENT", "A small program installed on each host. It connects out to VSERV and runs ActionBooks on that host."],
  ["Host Books & Workflows", "ActionBook (.book) runs steps on one host; ActionFlow (.flow) orchestrates books across many hosts."],
  ["Approvals", "A run that changes something waits for the approvers its approval line names, then runs. People and AI follow the same rules."],
  ["Runs & Action Logs", "Every run is recorded step by step, with its output and outcome, so you can see what happened and why."],
  ["Ask & Incidents", "Ask AI about your hosts, or let events open incidents; AI proposes books to run, and they go through approval too."],
];

/** Called on a fresh sign-in: the next shell shows the welcome (a reload of a live session does not). */
export function requestWelcome() {
  write(() => sessionStorage, PENDING_KEY);
}

/** Shown after each sign-in until "Don't show again" is checked. */
export function WelcomeDialog() {
  const [open, setOpen] = useState(() => read(() => sessionStorage, PENDING_KEY) && !read(() => localStorage, HIDE_KEY));
  const [hide, setHide] = useState(false);
  function close() {
    try { sessionStorage.removeItem(PENDING_KEY); } catch { /* no storage */ }
    if (hide) write(() => localStorage, HIDE_KEY);
    setOpen(false);
  }
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
      onClick={(e) => { if (e.target === e.currentTarget) close(); }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="welcome-title"
        className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-[var(--border-default)] bg-[var(--bg-surface)] shadow-2xl ring-1 ring-black/5"
      >
        <div className="relative px-6 py-5" style={{ background: "linear-gradient(135deg, #7c3aed, #4338ca)", color: "#fff" }}>
          <div className="text-[11px] font-semibold uppercase tracking-[0.2em]" style={{ color: "rgba(255,255,255,0.8)" }}>AI creates · humans approve · VIRCA executes</div>
          <h2 id="welcome-title" className="m-0 mt-1 text-xl font-semibold" style={{ color: "#fff" }}>Welcome to VIRCA</h2>
          <p className="m-0 mt-1 text-sm" style={{ color: "rgba(255,255,255,0.9)" }}>
            Run operations on your hosts safely: written as code, approved by people, recorded in full.
          </p>
          <button
            type="button"
            aria-label="Close"
            onClick={close}
            className="absolute right-3 top-3 flex h-7 w-7 items-center justify-center rounded-full text-white/80 hover:bg-white/15 hover:text-white"
          >
            ×
          </button>
        </div>
        <div className="overflow-y-auto px-6 py-5">
          <ol className="m-0 grid list-none gap-3 p-0 sm:grid-cols-2" data-testid="welcome-steps">
            {STEPS.map(([name, text], i) => (
              <li key={name} className="flex gap-3 rounded-xl border border-[var(--border-default)] p-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[var(--accent)] text-xs font-semibold text-white">{i + 1}</span>
                <div>
                  <div className="text-sm font-medium text-[var(--text-primary)]">{name}</div>
                  <div className="mt-0.5 text-xs leading-relaxed text-[var(--text-muted)]">{text}</div>
                </div>
              </li>
            ))}
          </ol>
          <p className="m-0 mt-4 text-xs text-[var(--text-muted)]">
            Start with <a className="text-[var(--accent)]" href="#hosts" onClick={close}>Hosts</a> to accept a VGENT, then try a book from{" "}
            <a className="text-[var(--accent)]" href="#books" onClick={close}>Host Books</a>. The{" "}
            <a className="text-[var(--accent)]" href="#help" onClick={close}>Help</a> page has the details.
          </p>
        </div>
        <div className="flex items-center gap-3 border-t border-[var(--border-default)] bg-[var(--bg-canvas)] px-6 py-3">
          <label className="mr-auto flex items-center gap-2 text-xs text-[var(--text-muted)]">
            <input type="checkbox" checked={hide} onChange={(e) => setHide(e.target.checked)} />
            Don't show again
          </label>
          <Button variant="primary" size="sm" onClick={close}>Get started</Button>
        </div>
      </div>
    </div>
  );
}
