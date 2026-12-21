// SPDX-License-Identifier: AGPL-3.0-only

import "@testing-library/jest-dom/vitest";

if (typeof window !== "undefined" && (!window.localStorage || typeof window.localStorage.setItem !== "function")) {
  const store = new Map<string, string>();
  const storage: Storage = {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
  Object.defineProperty(window, "localStorage", { value: storage, configurable: true });
}

if (typeof HTMLDialogElement !== "undefined") {
  HTMLDialogElement.prototype.showModal ??= function () { this.open = true; };
  HTMLDialogElement.prototype.close ??= function () { this.open = false; };
}

// The welcome dialog would cover every shell test; its own test clears this.
import { beforeEach } from "vitest";
beforeEach(() => {
  try { window.localStorage.setItem("virca.welcome.hidden", "1"); } catch { /* no storage */ }
});
