// SPDX-License-Identifier: AGPL-3.0-only

import { createPortal } from "react-dom";
import { Check, ChevronDown, LoaderCircle, RefreshCw } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { api } from "../../../src/api/client";
import { Button } from "../../../src/components/ui/Button";
import { FieldError, Input } from "../../../src/components/ui/Input";
import { failureReason, type ProviderDefaults, type Target } from "./aiConnection";

type Props = {
  id: string;
  value: string;
  onChange: (model: string) => void;
  defaults: ProviderDefaults[keyof ProviderDefaults];
  target: Target;
};

export function ModelCombobox(props: Props) {
  const { provider, base_url, profile } = props.target;
  // Remount on endpoint changes so a late response cannot populate another provider's list.
  return <ModelPicker key={JSON.stringify([provider, base_url, profile])} {...props} />;
}

// The native modal is in the top layer. Position relative to its padding box
// so the list can escape the scrolling form without leaving the dialog.
function positionList(anchor: HTMLElement, list: HTMLElement, host: Element) {
  const dialog = host instanceof HTMLDialogElement ? host : null;
  const bounds = dialog?.getBoundingClientRect();
  const rect = anchor.getBoundingClientRect();
  const margin = 8;
  const gap = 4;
  const left = Math.max(0, bounds?.left ?? 0) + margin;
  const top = Math.max(0, bounds?.top ?? 0) + margin;
  const right = Math.min(window.innerWidth, bounds?.right || window.innerWidth) - margin;
  const bottom = Math.min(window.innerHeight, bounds?.bottom || window.innerHeight) - margin;
  const width = Math.min(rect.width || 240, Math.max(0, right - left));
  const x = Math.max(left, Math.min(rect.left, right - width));
  const below = Math.max(top, rect.bottom + gap);
  const above = Math.min(bottom, rect.top - gap);
  const upwards = above - top > bottom - below;
  const available = Math.max(0, upwards ? above - top : bottom - below);
  const originX = dialog && bounds ? bounds.left + dialog.clientLeft - dialog.scrollLeft : 0;
  const originY = dialog && bounds ? bounds.top + dialog.clientTop - dialog.scrollTop : 0;
  Object.assign(list.style, {
    position: dialog ? "absolute" : "fixed",
    left: `${x - originX}px`,
    top: `${(upwards ? above : below) - originY}px`,
    transform: upwards ? "translateY(-100%)" : "none",
    width: `${width}px`,
    maxHeight: `min(19rem, ${available}px)`,
  });
}

// True once the anchor is entirely clipped by its scrolling ancestors or the
// viewport. A modal dialog is in the top layer, so clipping stops there. Empty
// rects (unlaid-out or jsdom elements) never count as clipped.
function scrolledOut(anchor: HTMLElement) {
  const rect = anchor.getBoundingClientRect();
  if (!rect.width && !rect.height) return false;
  let top = 0;
  let left = 0;
  let bottom = window.innerHeight;
  let right = window.innerWidth;
  for (let el = anchor.parentElement; el; el = el.parentElement) {
    const style = getComputedStyle(el);
    if (el instanceof HTMLDialogElement || /auto|scroll|hidden|clip/.test(style.overflowX + style.overflowY)) {
      const clip = el.getBoundingClientRect();
      if (clip.width || clip.height) {
        top = Math.max(top, clip.top);
        left = Math.max(left, clip.left);
        bottom = Math.min(bottom, clip.bottom);
        right = Math.min(right, clip.right);
      }
    }
    if (el instanceof HTMLDialogElement) break;
  }
  return rect.bottom <= top || rect.top >= bottom || rect.right <= left || rect.left >= right;
}

function ModelPicker({ id, value, onChange, defaults, target }: Props) {
  const anchor = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const [portal, setPortal] = useState<Element | null>(null);
  const open = portal !== null;
  const [filter, setFilter] = useState("");
  const [active, setActive] = useState(-1);
  const [live, setLive] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const remote = new Set(live);
  const suggested = [...new Set(defaults.models ?? [defaults.model])].filter((m) => !remote.has(m));
  const matches = (m: string) => m.toLowerCase().includes(filter.trim().toLowerCase());
  const first = [...remote].filter(matches);
  const second = suggested.filter(matches);
  const options = [...first, ...second];
  const custom = value.trim() && !remote.has(value.trim()) && !suggested.includes(value.trim());
  const optionId = (i: number) => id + "-option-" + i;

  const activeId = open && active >= 0 && active < options.length ? optionId(active) : undefined;
  useEffect(() => {
    if (activeId) document.getElementById(activeId)?.scrollIntoView?.({ block: "nearest" });
    else if (active >= 0) setActive(-1);
  }, [activeId, active]);

  function show() {
    const root = anchor.current;
    if (root && !root.closest("fieldset[disabled]")) {
      setPortal(root.closest("dialog[open]") ?? root.closest("main") ?? document.body);
    }
  }

  function close() {
    setPortal(null);
    setActive(-1);
    setFilter("");
  }

  useLayoutEffect(() => {
    const root = anchor.current;
    const menu = list.current;
    if (!portal || !root || !menu) return;

    const update = (event?: Event) => {
      // Scrolling the options themselves must not move or dismiss the list.
      if (event?.type === "scroll" && event.target instanceof Node && menu.contains(event.target)) return;
      positionList(root, menu, portal);
      if (scrolledOut(root)) close();
    };
    const dismissOutside = (event: Event) => {
      const path = event.composedPath();
      if (!path.includes(root) && !path.includes(menu)) close();
    };
    // The portalled options do not inherit disabled from the surrounding form.
    const disabled = new MutationObserver(() => {
      if (root.closest("fieldset[disabled]")) close();
    });
    for (let field = root.closest("fieldset"); field; field = field.parentElement?.closest("fieldset") ?? null) {
      disabled.observe(field, { attributes: true, attributeFilter: ["disabled"] });
    }
    const resize = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(() => update());
    resize?.observe(root);
    resize?.observe(portal);
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    portal.addEventListener("animationend", update);
    document.addEventListener("pointerdown", dismissOutside, true);
    document.addEventListener("focusin", dismissOutside, true);
    update();
    return () => {
      disabled.disconnect();
      resize?.disconnect();
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
      portal.removeEventListener("animationend", update);
      document.removeEventListener("pointerdown", dismissOutside, true);
      document.removeEventListener("focusin", dismissOutside, true);
    };
  }, [portal]);

  function choose(model: string) {
    if (anchor.current?.closest("fieldset[disabled]")) return close();
    onChange(model);
    close();
    anchor.current?.querySelector("input")?.focus();
  }

  async function fetchModels() {
    setBusy(true);
    setError("");
    setLive(null);
    close();
    try {
      const { provider, base_url, profile, api_key } = target;
      const result = await api.post<{ models: string[] }>("/api/settings/models", {
        provider, base_url, profile, api_key,
      });
      setLive([...new Set(result.models)]);
    } catch (e) {
      setError(failureReason(e instanceof Error ? e.message : ""));
    } finally {
      setBusy(false);
    }
  }

  function group(title: string, items: string[], offset: number) {
    if (!items.length) return null;
    return (
      <div role="group" aria-label={title}>
        <div className="px-2 py-1 text-xs font-semibold text-[var(--text-muted)]">{title}</div>
        {items.map((m, i) => (
          <div key={m} id={optionId(i + offset)} role="option" aria-selected={m === value}
            className={`flex items-center justify-between gap-1 cursor-pointer rounded px-2 py-1.5 text-sm [overflow-wrap:anywhere] ${active === i + offset ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]" : "hover:bg-[var(--bg-hover)]"}`}
            onMouseDown={(e) => e.preventDefault()} onClick={() => choose(m)}>
            {m}{m === value && <Check className="size-4 shrink-0" />}
          </div>
        ))}
      </div>
    );
  }

  // Start out of flow: a static list inside the flex dialog would shrink the
  // form's clip box before the first measurement and read as scrolled out.
  const listbox = open && (
    <div ref={list} role="listbox" id={id + "-list"} aria-label="Available models"
      className={`${portal instanceof HTMLDialogElement ? "absolute" : "fixed"} z-[70] overflow-y-auto overscroll-contain rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] p-1 text-[var(--text-primary)] shadow-lg`}>
      {group(`From provider (${first.length})`, first, 0)}
      {group("Suggested", second, first.length)}
      {custom && <div id={id + "-hint"} className="p-2 text-xs text-[var(--text-secondary)] [overflow-wrap:anywhere]">Use “{value}” as a custom model ID.</div>}
      {!custom && !options.length && <div id={id + "-hint"} className="p-2 text-xs">Type a custom model ID.</div>}
    </div>
  );

  return (
    <>
      <div className="flex items-center gap-2">
        <div ref={anchor} className="relative min-w-0 flex-1">
          <Input id={id} role="combobox" autoComplete="off" aria-autocomplete="list"
            aria-expanded={open} aria-controls={open ? id + "-list" : undefined}
            aria-activedescendant={activeId}
            aria-describedby={open && (custom || !options.length) ? id + "-hint" : undefined}
            value={value} placeholder={defaults.model} style={{ paddingRight: 32 }}
            onChange={(e) => {
              onChange(e.target.value);
              setFilter(e.target.value);
              setActive(-1);
              show();
            }}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.currentTarget.matches(":disabled")) return;
              if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                show();
                const n = options.length;
                if (n) setActive(e.key === "ArrowDown" ? (active + 1) % n : active <= 0 ? n - 1 : active - 1);
              } else if (open && e.key === "Enter") {
                e.preventDefault();
                choose(options[active] ?? value);
              } else if (open && (e.key === "Escape" || e.key === "Tab")) {
                if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); }
                close();
              }
            }} />
          <button type="button" aria-label="Show models" className="absolute inset-y-0 right-0 grid w-8 cursor-pointer place-items-center text-[var(--text-secondary)]"
            onClick={() => { anchor.current?.querySelector("input")?.focus(); open ? close() : show(); }}>
            <ChevronDown className="size-4" />
          </button>
        </div>
        {portal && createPortal(
          portal === document.body ? <div role="region" aria-label="Available models">{listbox}</div> : listbox,
          portal,
        )}
        <Button size="sm" disabled={busy} onClick={fetchModels}>
          {busy ? <LoaderCircle className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
          {busy ? "Fetching…" : "Fetch models"}
        </Button>
      </div>
      {live && <p role="status" className="mt-1 text-xs text-[var(--text-secondary)]">Loaded {live.length} models from provider</p>}
      <FieldError message={error} />
    </>
  );
}
