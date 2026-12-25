// SPDX-License-Identifier: AGPL-3.0-only

import { Theme as AstryxTheme, vircaTheme } from "@virca/ui/theme";
import { StrictMode, useEffect, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { bootThemeSync, readStoredTheme, subscribeTheme, type Theme } from "../../src/lib/theme";
import { ToastProvider } from "../../src/components/ui/Toast";
import { PilotApp } from "./PilotApp";
import "./pilot.css";
import "../../src/styles/app.css";

bootThemeSync();

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});

/** The same design-system theme as the Web UI, so shared components (primary buttons) match. */
function Themed({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<Theme>(() => readStoredTheme());
  useEffect(() => subscribeTheme(setMode), []);
  return <AstryxTheme theme={vircaTheme} mode={mode}>{children}</AstryxTheme>;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <Themed>
        <ToastProvider>
          <PilotApp />
        </ToastProvider>
      </Themed>
    </QueryClientProvider>
  </StrictMode>,
);
