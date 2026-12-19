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

const FLOW: [string, string][] = [
  ["Deploy functions", "Approved host functions are deployed to VGENT on each host ahead of time. They are the guardrail: a host can only do what its deployed functions allow."],
  ["Write a book or flow", "An AI agent over MCP (or a person) writes an ActionBook (.book) or ActionFlow (.flow) that calls those functions, and asks VSERV to run it."],
  ["Approve", "VSERV checks the approval line. A run that changes something waits for the approvers it names; people and AI follow the same rules."],
  ["Run and record", "VGENT runs the steps by calling only its deployed functions. Every step, output and outcome lands in Runs and Action Logs."],
];

const box = { fill: "var(--bg-surface)", stroke: "var(--border-default)", strokeWidth: 1.5 };
const label = { fill: "var(--text-primary)", fontSize: 13, fontWeight: 600 };
const sub = { fill: "var(--text-muted)", fontSize: 10.5 };
const edge = { fill: "var(--text-muted)", fontSize: 10 };
const line = { stroke: "var(--text-muted)", strokeWidth: 1.5, fill: "none", markerEnd: "url(#welcome-arrow)" };
const accentLine = { ...line, stroke: "var(--accent)", markerEnd: "url(#welcome-arrow-accent)" };

/** Functions are deployed first and bound what runs; books and flows are written on top and requested through VSERV. */
function RelationDiagram() {
  return (
    <svg viewBox="0 0 640 260" role="img" aria-label="Approved functions are deployed to VGENT on each host; an AI agent over MCP writes books and flows from those functions and asks VSERV to run them; people approve; VGENT runs only deployed functions and the results are recorded" className="block h-auto w-full" data-testid="welcome-diagram">
      <defs>
        <marker id="welcome-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" fill="var(--text-muted)" />
        </marker>
        <marker id="welcome-arrow-accent" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" fill="var(--accent)" />
        </marker>
      </defs>
      {/* Who writes and who approves */}
      <rect x="4" y="40" width="130" height="58" rx="10" {...box} />
      <text x="69" y="63" textAnchor="middle" {...label}>AI agent</text>
      <text x="69" y="79" textAnchor="middle" {...sub}>MCP · writes books</text>
      <rect x="4" y="160" width="130" height="58" rx="10" {...box} />
      <text x="69" y="183" textAnchor="middle" {...label}>People</text>
      <text x="69" y="199" textAnchor="middle" {...sub}>review · approve</text>
      {/* VSERV */}
      <rect x="196" y="6" width="226" height="248" rx="14" fill="var(--bg-canvas)" stroke="var(--accent)" strokeWidth="2" />
      <text x="309" y="28" textAnchor="middle" fill="var(--accent)" fontSize="14" fontWeight="700">VSERV</text>
      <rect x="210" y="40" width="198" height="44" rx="8" {...box} />
      <text x="309" y="59" textAnchor="middle" {...label}>Books &amp; Flows</text>
      <text x="309" y="74" textAnchor="middle" {...sub}>call functions, nothing else</text>
      <rect x="210" y="94" width="198" height="44" rx="8" {...box} />
      <text x="309" y="113" textAnchor="middle" {...label}>Approvals</text>
      <text x="309" y="128" textAnchor="middle" {...sub}>approval line decides who signs</text>
      <rect x="210" y="148" width="198" height="44" rx="8" {...box} />
      <text x="309" y="167" textAnchor="middle" {...label}>Runs &amp; Action Logs</text>
      <text x="309" y="182" textAnchor="middle" {...sub}>every step recorded</text>
      <rect x="210" y="202" width="198" height="44" rx="8" fill="var(--bg-surface)" stroke="var(--accent)" strokeWidth="1.5" />
      <text x="309" y="221" textAnchor="middle" {...label}>Functions</text>
      <text x="309" y="236" textAnchor="middle" {...sub}>approved library · the guardrail</text>
      {/* Hosts with deployed functions */}
      {[20, 100, 180].map((y, i) => (
        <g key={y}>
          <rect x="500" y={y} width="136" height="64" rx="10" {...box} />
          <text x="568" y={y + 21} textAnchor="middle" {...label}>VGENT</text>
          <text x="568" y={y + 35} textAnchor="middle" {...sub}>{`host ${i + 1}`}</text>
          <rect x="516" y={y + 42} width="104" height="15" rx="7.5" fill="none" stroke="var(--accent)" strokeWidth="1" />
          <text x="568" y={y + 53} textAnchor="middle" fill="var(--accent)" fontSize="9.5" fontWeight="600">deployed functions</text>
        </g>
      ))}
      {/* Edges */}
      <path d="M134,62 L208,62" {...line} />
      <text x="140" y="54" {...edge}>request run</text>
      <path d="M134,186 L208,122" {...line} />
      <text x="140" y="140" {...edge}>approve</text>
      <path d="M408,224 C450,224 460,90 498,72" {...accentLine} />
      <path d="M408,224 C450,224 460,150 498,150" {...accentLine} />
      <path d="M408,224 L498,226" {...accentLine} />
      <text x="424" y="252" fill="var(--accent)" fontSize="10" fontWeight="600">1 deploy first</text>
      <path d="M408,116 L498,40" {...line} />
      <text x="440" y="66" {...edge}>2 run steps</text>
      <path d="M498,128 L410,168" {...line} strokeDasharray="4 3" />
      <text x="452" y="160" {...edge}>results</text>
    </svg>
  );
}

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
        className="flex max-h-[85vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-[var(--border-default)] bg-[var(--bg-surface)] shadow-2xl ring-1 ring-black/5"
      >
        <div className="relative px-6 py-5" style={{ background: "linear-gradient(135deg, #7c3aed, #4338ca)", color: "#fff" }}>
          <div className="text-[11px] font-semibold uppercase tracking-[0.2em]" style={{ color: "rgba(255,255,255,0.8)" }}>Functions bound · AI creates · humans approve · VIRCA executes</div>
          <h2 id="welcome-title" className="m-0 mt-1 text-xl font-semibold" style={{ color: "#fff" }}>Welcome to VIRCA</h2>
          <p className="m-0 mt-1 text-sm" style={{ color: "rgba(255,255,255,0.9)" }}>
            Let AI agents work safely on your production systems. Hosts run only the functions you deployed; AI writes books from them, people approve, VIRCA executes and records.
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
          <RelationDiagram />
          <ol className="m-0 mt-4 grid list-none gap-3 p-0 sm:grid-cols-2" data-testid="welcome-steps">
            {FLOW.map(([name, text], i) => (
              <li key={name} className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[var(--accent)] text-xs font-semibold text-white">{i + 1}</span>
                <div>
                  <div className="text-sm font-medium text-[var(--text-primary)]">{name}</div>
                  <div className="mt-0.5 text-xs leading-relaxed text-[var(--text-muted)]">{text}</div>
                </div>
              </li>
            ))}
          </ol>
          <p className="m-0 mt-4 text-xs text-[var(--text-muted)]">
            Start with <a className="text-[var(--accent)]" href="#hosts" onClick={close}>Hosts</a> to accept a VGENT, browse the{" "}
            <a className="text-[var(--accent)]" href="#books" onClick={close}>Library</a> functions and books. The{" "}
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
