// SPDX-License-Identifier: AGPL-3.0-only

import { useLayoutEffect, useState } from "react";
import { Button } from "../ui/Button";

let dirtyEditors = 0;

export function useUnsavedDraft(dirty: boolean) {
  useLayoutEffect(() => {
    if (!dirty) return;
    dirtyEditors++;
    return () => { dirtyEditors--; };
  }, [dirty]);
}

function claimReload() {
  // Scope to the app mount in this tab. Never store route arguments or draft contents.
  const key = `virca:preload-reload:${window.location.pathname}`;
  try {
    if (window.sessionStorage.getItem(key)) return false;
    window.sessionStorage.setItem(key, "1");
    return true;
  } catch {
    // Without a persistent guard a broken chunk could cause a reload loop.
    return false;
  }
}

export function PreloadRecovery({ reload = reloadPage }: { reload?: () => void }) {
  const [visible, setVisible] = useState(false);

  useLayoutEffect(() => {
    // Native forms may be mid-edit when a different chunk is requested.
    // Keep failed submissions protected until the form resets or unmounts.
    const edited = new WeakSet<HTMLFormElement>();
    function onInput({ target }: Event) {
      if (target instanceof HTMLElement) {
        const form = target.closest("form");
        if (form) edited.add(form);
      }
    }
    function onReset({ target }: Event) {
      if (target instanceof HTMLFormElement) edited.delete(target);
    }
    function onError(event: Event) {
      event.preventDefault();
      if (!dirtyEditors && !Array.from(document.forms).some((form) => edited.has(form)) && claimReload()) {
        reload();
      } else {
        setVisible(true);
      }
    }
    document.addEventListener("input", onInput, true);
    document.addEventListener("reset", onReset, true);
    window.addEventListener("vite:preloadError", onError);
    return () => {
      document.removeEventListener("input", onInput, true);
      document.removeEventListener("reset", onReset, true);
      window.removeEventListener("vite:preloadError", onError);
    };
  }, [reload]);

  if (!visible) return null;
  return (
    <div role="alert" className="fixed inset-x-3 bottom-4 z-50 mx-auto flex w-fit max-w-[calc(100%-1.5rem)] flex-wrap items-center gap-3 rounded-[var(--r-lg)] border border-[var(--warn-border)] bg-[var(--warn-surface)] p-3 text-sm text-[var(--warn-ink)] shadow-md">
      A new version of VIRCA is available. Save your draft and reload.
      <Button size="sm" onClick={reload}>Reload</Button>
      <Button size="sm" variant="ghost" onClick={() => setVisible(false)}>Dismiss</Button>
    </div>
  );
}

function reloadPage() {
  window.location.reload();
}
