// SPDX-License-Identifier: AGPL-3.0-only

import { VircaBrand } from "@virca/ui/icons";
import { useState, type FormEvent } from "react";
import { api, ApiError, appPath } from "../../api/client";
import type { MeResponse, SetupStatusResponse } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { Card, CardBody } from "../../components/ui/Card";
import { FieldError, Input, Label } from "../../components/ui/Input";

export function SetupForm({
  setup,
  onAuthenticated,
}: {
  setup: SetupStatusResponse;
  onAuthenticated: (me: MeResponse) => void;
}) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const minLen = setup.min_password_length || 8;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.post(
        "/api/setup",
        { username, password, code: setup.code_required ? code : "" },
        { suppressUnauthorized: true },
      );
      const me = await api.post<MeResponse>(
        "/api/login",
        { username, password },
        { suppressUnauthorized: true },
      );
      onAuthenticated(me);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create admin account");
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
              Create the first admin
            </h1>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              No accounts exist yet. This account manages hosts, roles, and approvals.
            </p>
          </div>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3.5">
            <div>
              <Label htmlFor="setup-username">Username</Label>
              <Input
                id="setup-username"
                name="username"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div>
              <Label htmlFor="setup-password">Password (at least {minLen} characters)</Label>
              <Input
                id="setup-password"
                name="password"
                type="password"
                autoComplete="new-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {setup.code_required && (
              <div>
                <Label htmlFor="setup-code">Setup code (printed on the vserv console)</Label>
                <Input
                  id="setup-code"
                  name="code"
                  required
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                />
              </div>
            )}
            <FieldError message={error} />
            <Button type="submit" variant="primary" className="w-full" disabled={busy}>
              {busy ? "Creating admin..." : "Create admin"}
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
