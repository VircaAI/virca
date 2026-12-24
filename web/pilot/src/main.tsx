// SPDX-License-Identifier: AGPL-3.0-only

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { bootThemeSync } from "../../src/lib/theme";
import { ToastProvider } from "../../src/components/ui/Toast";
import { PilotApp } from "./PilotApp";
import "../../src/styles/tokens.css";
import "../../src/styles/app.css";

bootThemeSync();

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <PilotApp />
      </ToastProvider>
    </QueryClientProvider>
  </StrictMode>,
);
