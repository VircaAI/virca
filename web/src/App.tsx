// SPDX-License-Identifier: AGPL-3.0-only

import { Theme as AstryxTheme, vircaTheme } from "@virca/ui/theme";
import { useEffect, useState } from "react";
import { PreloadRecovery } from "./components/layout/PreloadRecovery";
import { AppShell } from "./components/layout/AppShell";
import { ToastProvider } from "./components/ui/Toast";
import { AuthGate } from "./features/auth/AuthGate";
import { readStoredTheme, subscribeTheme, type Theme } from "./lib/theme";

export function App() {
  const [themeMode, setThemeMode] = useState<Theme>(() => readStoredTheme());

  useEffect(() => subscribeTheme(setThemeMode), []);

  return (
    <AstryxTheme theme={vircaTheme} mode={themeMode}>
      <ToastProvider>
        <PreloadRecovery />
        <AuthGate>{({ me, onLogout }) => <AppShell me={me} onLogout={onLogout} />}</AuthGate>
      </ToastProvider>
    </AstryxTheme>
  );
}
