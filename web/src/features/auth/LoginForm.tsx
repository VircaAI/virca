// SPDX-License-Identifier: AGPL-3.0-only

import { VircaBrand } from "@virca/ui/icons";
import { useState, type FormEvent } from "react";
import { api, ApiError, appPath } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { Card, CardBody } from "../../components/ui/Card";
import { FieldError, Input, Label } from "../../components/ui/Input";

export function LoginForm({
  notice,
  onAuthenticated,
}: {
  notice?: string | null;
  onAuthenticated: (me: MeResponse) => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const me = await api.post<MeResponse>(
        "/api/login",
        { username, password },
        { suppressUnauthorized: true },
      );
      onAuthenticated(me);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex flex-col items-center justify-center p-6">
      <Card className="w-full max-w-md">
        <CardBody className="p-6">
          <div className="mb-5">
            <VircaBrand wordmark="VIRCA" size="md" />
            <h1 className="mt-3 text-lg font-semibold text-[var(--ink-1)] m-0">
              Sign in to VIRCA
            </h1>
            {notice && <p className="mt-1.5 text-xs text-[var(--warn)] m-0">{notice}</p>}
          </div>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3.5">
            <div>
              <Label htmlFor="login-username">Username</Label>
              <Input
                id="login-username"
                name="username"
                autoComplete="username"
                autoFocus
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div>
              <Label htmlFor="login-password">Password</Label>
              <Input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <FieldError message={error} />
            <Button type="submit" variant="primary" className="w-full" disabled={busy}>
              {busy ? "Signing in..." : "Sign in"}
            </Button>
          </form>
        </CardBody>
      </Card>
      <p className="mt-4 text-xs text-[var(--text-muted)]">
        © 2026 Whatap Global Inc. · AGPL-3.0 or commercial ·{" "}
        <a className="underline hover:text-[var(--text-primary)]" href={appPath("/legal/COMMERCIAL.md")} target="_blank" rel="noopener noreferrer">
          Licensing
        </a>
      </p>
    </div>
  );
}
