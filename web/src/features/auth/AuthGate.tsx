// SPDX-License-Identifier: AGPL-3.0-only

import { requestWelcome } from "../../components/layout/WelcomeDialog";
import { useCallback, useEffect, useState, useRef, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { VircaBrand } from "@virca/ui/icons";
import { Card, CardBody } from "../../components/ui/Card";
import { ErrorNotice } from "../../components/ui/ErrorNotice";
import { api, ApiError, setCsrfToken, setUnauthorizedHandler } from "../../api/client";
import type { MeResponse, SetupStatusResponse } from "../../api/types";
import { inviteToken, navigate } from "../../router/hashRouter";
import { InviteForm } from "./InviteForm";
import { LoginForm } from "./LoginForm";
import { SetupForm } from "./SetupForm";
import { setSessionPermissions } from "../../lib/session";

type AuthState =
  | { phase: "loading" }
  | { phase: "setup"; setup: SetupStatusResponse }
  | { phase: "invite"; token: string }
  | { phase: "login"; notice?: string }
  | { phase: "error"; message: string }
  | { phase: "authenticated"; me: MeResponse };

/**
 * True for a path that stays on this site. Checked here too, so a wrong server value cannot send the
 * browser elsewhere: it reads "\\" as "/" and drops tabs and newlines, so "/\\host" acts like "//host".
 */
function isSameSitePath(path: unknown): path is string {
  return typeof path === "string" && /^\/(?!\/)[^\\\s]*$/.test(path);
}

export function AuthGate({
  children,
}: {
  children: (ctx: { me: MeResponse; onLogout: () => Promise<void>; refreshMe: () => Promise<void> }) => ReactNode;
}) {
  const queryClient = useQueryClient();
  const [state, setState] = useState<AuthState>({ phase: "loading" });

  const acceptSession = useCallback((me: MeResponse) => {
    setCsrfToken(me.csrf);
    setSessionPermissions(me.permissions);
    setState({ phase: "authenticated", me });
    if (me.welcome_seen === false) {
      api.post("/api/me/welcome-seen", undefined, { suppressUnauthorized: true }).catch(() => {});
      navigate("#help/start", true);
    } else if (!window.location.hash || window.location.hash === "#") {
      navigate("#overview", true);
    }
  }, []);
  // A sign-in through a form (not a reload of a live session) shows the welcome.
  const signedIn = useCallback((me: MeResponse) => {
    requestWelcome();
    acceptSession(me);
  }, [acceptSession]);

  const currentInvite = useRef<string | null>(null);
  const bootRequest = useRef<AbortController | null>(null);
  const boot = useCallback(async () => {
    bootRequest.current?.abort();
    const controller = new AbortController();
    bootRequest.current = controller;
    const options = { suppressUnauthorized: true, signal: controller.signal };
    const token = inviteToken(window.location.hash);
    currentInvite.current = token;
    setState({ phase: "loading" });
    try {
      const setup = await api.get<SetupStatusResponse>("/api/setup", options);
      if (controller.signal.aborted) return;
      if (setup.needs_setup) {
        if (token) clearInvite();
        setCsrfToken("");
        setState({ phase: "setup", setup });
        return;
      }
      if (token) {
        setCsrfToken("");
        queryClient.clear();
        setState({ phase: "invite", token });
        return;
      }
      const me = await api.get<MeResponse>("/api/me", options);
      if (!controller.signal.aborted) acceptSession(me);
    } catch (e) {
      if (controller.signal.aborted) return;
      setCsrfToken("");
      // Only 401 means "not signed in"; a server or network failure is not a reason to ask for a password.
      if (e instanceof ApiError && e.status === 401) {
        setState({ phase: "login" });
      } else {
        setState({ phase: "error", message: e instanceof Error ? e.message : "unknown error" });
      }
    }
  }, [acceptSession, queryClient]);

  useEffect(() => {
    const checkInvite = () => {
      if (inviteToken(window.location.hash) !== currentInvite.current) void boot();
    };
    window.addEventListener("hashchange", checkInvite);
    void boot();
    return () => {
      bootRequest.current?.abort();
      window.removeEventListener("hashchange", checkInvite);
    };
  }, [boot]);

  function clearInvite() {
    currentInvite.current = null;
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setCsrfToken("");
      queryClient.clear();
      setState((prev) =>
        prev.phase === "invite"
          ? prev
          : prev.phase === "authenticated"
            ? { phase: "login", notice: "Session ended. Sign in again." }
            : { phase: "login" },
      );
    });
    return () => setUnauthorizedHandler(null);
  }, [queryClient]);

  const onLogout = useCallback(async () => {
    let next: unknown;
    try {
      const res = await api.post<{ signed_out_path?: string } | undefined>("/api/logout", undefined, {
        suppressUnauthorized: true,
      });
      next = res?.signed_out_path;
    } catch {
      // ignore logout transport errors
    }
    setCsrfToken("");
    queryClient.clear();
    setState({ phase: "login" });
    if (isSameSitePath(next)) window.location.assign(next);
  }, [queryClient]);

  const refreshMe = useCallback(async () => {
    const me = await api.get<MeResponse>("/api/me");
    setCsrfToken(me.csrf);
    setState({ phase: "authenticated", me });
  }, []);

  if (state.phase === "loading") {
    return (
      <div className="min-h-screen flex items-center justify-center text-sm text-[var(--text-muted)]">
        Loading VIRCA...
      </div>
    );
  }

  if (state.phase === "invite") {
    return (
      <InviteForm
        key={state.token}
        token={state.token}
        clearInvite={clearInvite}
        onAuthenticated={signedIn}
        onExit={() => {
          clearInvite();
          void boot();
        }}
        onLoginError={(notice) => setState({ phase: "login", notice })}
      />
    );
  }

  if (state.phase === "setup") {
    return <SetupForm setup={state.setup} onAuthenticated={signedIn} />;
  }

  if (state.phase === "login") {
    return <LoginForm notice={state.notice} onAuthenticated={signedIn} />;
  }

  if (state.phase === "error") {
    return (
      <div className="flex min-h-screen items-center justify-center p-6">
        <Card className="w-full max-w-md">
          <CardBody className="space-y-4">
            <VircaBrand wordmark="VIRCA" size="md" />
            <ErrorNotice onRetry={() => void boot()}>Could not reach VIRCA: {state.message}</ErrorNotice>
          </CardBody>
        </Card>
      </div>
    );
  }

  return <>{children({ me: state.me, onLogout, refreshMe })}</>;
}
