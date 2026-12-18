// SPDX-License-Identifier: AGPL-3.0-only

import { VircaBrand } from "@virca/ui/icons";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { Card, CardBody } from "../../components/ui/Card";
import { FieldError, Input, Label } from "../../components/ui/Input";

interface Invite {
  username: string;
  expires_ms: number;
  min_password_length: number;
}
interface Props {
  token: string;
  onAuthenticated: (me: MeResponse) => void;
  onExit: () => void;
  clearInvite: () => void;
  onLoginError: (message: string) => void;
}

export function InviteForm({ token, onAuthenticated, onExit, clearInvite, onLoginError }: Props) {
  const path = "/api/invite/" + encodeURIComponent(token);
  const [info, setInfo] = useState<Invite>();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [unavailable, setUnavailable] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);
  // Keep tokens and passwords out of the query and mutation caches.
  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    api
      .get<Invite>(path, { suppressUnauthorized: true, signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) setInfo(data);
      })
      .catch((e) => {
        if (!controller.signal.aborted) setUnavailable(e.message);
      });
    return () => controller.abort();
  }, [path]);
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!info || busy) return;
    if (password !== confirm) return setError("Passwords do not match");
    if ([...password].length < info.min_password_length)
      return setError("Choose at least " + info.min_password_length + " characters.");
    if (new TextEncoder().encode(password).length > 1024) return setError("Password must be at most 1024 bytes.");
    setBusy(true);
    setError("");
    const options = { suppressUnauthorized: true, signal: request.current?.signal };
    try {
      const result = await api.post<{ ok: boolean; username: string }>(path, { password }, options);
      if (options.signal?.aborted) return;
      clearInvite();
      setPassword("");
      setConfirm("");
      try {
        const me = await api.post<MeResponse>("/api/login", { username: result.username, password }, options);
        if (!options.signal?.aborted) onAuthenticated(me);
      } catch (e) {
        if (!options.signal?.aborted) onLoginError(e instanceof Error ? e.message : "Password set. Please sign in.");
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) setUnavailable(e.message);
      else setError(e instanceof Error ? e.message : "Could not set password");
      setBusy(false);
    }
  }
  return (
    <div className="min-h-screen flex items-center justify-center p-6">
      <Card className="w-full max-w-md">
        <CardBody className="p-6 space-y-4 text-sm text-[var(--ink-2)]">
          <VircaBrand wordmark="VIRCA" size="md" />
          <h1 className="text-lg font-semibold text-[var(--ink-1)]">
            {unavailable ? "Invite link unavailable" : "Set your VIRCA password"}
          </h1>
          {unavailable ? (
            <>
              <FieldError message={unavailable} />
              <Button variant="primary" className="w-full" onClick={onExit}>
                Go to sign in
              </Button>
            </>
          ) : !info ? (
            "Loading…"
          ) : (
            <>
              <p>
                Account <strong>{info.username}</strong> · Choose at least {info.min_password_length} characters. This
                link works once.
              </p>
              <form className="space-y-3" onSubmit={submit}>
                <div>
                  <Label htmlFor="invite-pass">New password</Label>
                  <Input
                    id="invite-pass"
                    type="password"
                    autoComplete="new-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="invite-confirm">Confirm password</Label>
                  <Input
                    id="invite-confirm"
                    type="password"
                    autoComplete="new-password"
                    required
                    value={confirm}
                    onChange={(e) => setConfirm(e.target.value)}
                  />
                </div>
                <FieldError message={error} />
                <Button variant="primary" type="submit" className="w-full" disabled={busy}>
                  Set password &amp; sign in
                </Button>
              </form>
            </>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
