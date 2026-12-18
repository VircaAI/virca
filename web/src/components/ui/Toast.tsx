// SPDX-License-Identifier: AGPL-3.0-only

import { createContext, useCallback, useContext, useState, type ReactNode } from "react";

export interface ToastItem {
  id: number;
  tone: "ok" | "error" | "info";
  message: string;
}

interface ToastContextValue {
  push: (message: string, tone?: ToastItem["tone"]) => void;
}

const ToastContext = createContext<ToastContextValue>({
  push: () => {},
});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const push = useCallback((message: string, tone: ToastItem["tone"] = "info") => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setItems((prev) => [...prev, { id, tone, message }]);
    window.setTimeout(() => {
      setItems((prev) => prev.filter((x) => x.id !== id));
    }, 3500);
  }, []);

  return (
    <ToastContext.Provider value={{ push }}>
      {children}
      <div className="fixed top-14 right-5 z-50 flex flex-col gap-2 max-w-sm pointer-events-none" aria-live="polite">
        {items.map((t) => (
          <div
            key={t.id}
            className="pointer-events-auto rounded-[var(--r-md)] border px-3.5 py-2 text-xs font-medium shadow-md"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor:
                t.tone === "error" ? "var(--major-line)" : t.tone === "ok" ? "var(--ok-border)" : "var(--line-strong)",
              color: t.tone === "error" ? "var(--major-ink)" : "var(--ink-1)",
            }}
          >
            {t.message}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}
