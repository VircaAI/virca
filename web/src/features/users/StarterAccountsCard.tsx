// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, KeyRound, X } from "lucide-react";
import { useState } from "react";
import { api } from "../../api/client";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../components/ui/Card";
import { FieldError, Input, Label } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";

interface StarterAccount {
  name: string;
  role: string;
  kind: "person" | "token";
  exists: boolean;
}
interface CreateResult {
  created: string[];
  skipped: string[];
  tokens: { name: string; token: string }[];
  line: string[];
}

const KEY = ["governance", "starter-accounts"];

/**
 * The default accounts, created in one step by an admin (nothing is created at first start).
 * Shown while any of them is missing; lists only the missing ones.
 */
export function StarterAccountsCard() {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<{ accounts: StarterAccount[] }>("/api/starter-accounts") });
  const missing = (q.data?.accounts ?? []).filter((a) => !a.exists);
  const [skip, setSkip] = useState<Record<string, boolean>>({});
  const [pw, setPw] = useState<Record<string, string>>({});
  const [same, setSame] = useState(false);
  const [result, setResult] = useState<CreateResult | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const chosen = missing.filter((a) => !skip[a.name]);
  const people = missing.filter((a) => a.kind === "person");
  const passwordOf = (name: string) => (same && people[0] ? pw[people[0].name] ?? "" : pw[name] ?? "");
  const lacking = chosen.filter((a) => a.kind === "person" && !passwordOf(a.name));

  const create = useMutation({
    mutationFn: () =>
      api.post<CreateResult>("/api/starter-accounts", {
        names: chosen.map((a) => a.name),
        passwords: Object.fromEntries(chosen.filter((a) => a.kind === "person").map((a) => [a.name, passwordOf(a.name)])),
      }),
    onSuccess: (r) => {
      setResult(r);
      setError(null);
      setPw({});
      toast.push(`Created ${r.created.join(", ") || "nothing"}.`, "ok");
      for (const k of [KEY, ["governance", "users"], ["governance", "mcp-tokens"], ["governance", "approvers"]]) void qc.invalidateQueries({ queryKey: k });
    },
    onError: (e) => setError(e instanceof Error ? e.message : "Create failed."),
  });

  const reveal = result && result.tokens.length > 0 && (
    <div className="space-y-2 rounded-lg border border-[var(--ok)]/40 bg-[var(--ok-soft)] p-3" data-testid="starter-tokens">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <KeyRound className="h-4 w-4 text-[var(--ok)]" /> Starter tokens created
        </div>
        <button type="button" aria-label="Dismiss starter tokens" onClick={() => setResult(null)} className="rounded p-1 text-[var(--text-muted)] cursor-pointer">
          <X className="h-4 w-4" />
        </button>
      </div>
      <p className="m-0 text-xs text-[var(--text-secondary)]">Copy each token now. It is shown only once and cannot be retrieved again.</p>
      {result.tokens.map((t) => (
        <div key={t.name} className="flex items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] px-3 py-2">
          <span className="w-24 shrink-0 font-mono text-xs">{t.name}</span>
          <code className="flex-1 font-mono text-xs break-all">{t.token}</code>
          <Button
            size="sm"
            variant="primary"
            aria-label={`Copy ${t.name} token`}
            onClick={() => {
              void navigator.clipboard?.writeText(t.token).catch(() => {});
              setCopied(t.name);
            }}
          >
            {copied === t.name ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copied === t.name ? "Copied" : "Copy"}
          </Button>
        </div>
      ))}
    </div>
  );

  if (!q.data || missing.length === 0) return reveal ? <>{reveal}</> : null;
  return (
    <>
      {reveal}
      <Card id="starter-accounts" data-testid="starter-accounts">
        <CardHeader>
          <div>
            <CardTitle>Starter accounts</CardTitle>
            <p className="mt-1 m-0 text-xs text-[var(--text-muted)]">
              Create the default people and AI tokens in one step. Untick any you do not want. The approver chain becomes operman → superman →
              admin, and ai_superman is listed as an AI approver, switched off. What each role may do:{" "}
              <a className="text-[var(--accent)] hover:underline" href="#roles">Roles and permissions</a>.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-2 text-sm">
          {missing.map((a) => (
            <div key={a.name} className="flex flex-wrap items-center gap-3">
              <label className="inline-flex w-56 items-center gap-2">
                <input type="checkbox" checked={!skip[a.name]} onChange={(e) => setSkip({ ...skip, [a.name]: !e.target.checked })} />
                <span className="font-mono">{a.name}</span>
                <span className="text-xs text-[var(--text-muted)]">{a.kind === "person" ? "person" : "MCP token"} · {a.role}</span>
              </label>
              {a.kind === "person" && !(same && people[0] && a.name !== people[0].name) && (
                <div className="flex items-center gap-2">
                  <Label htmlFor={`starter-pw-${a.name}`} className="sr-only">
                    Password for {a.name}
                  </Label>
                  <Input
                    id={`starter-pw-${a.name}`}
                    type="password"
                    autoComplete="new-password"
                    placeholder={same ? "Password for both" : `Password for ${a.name}`}
                    value={pw[a.name] ?? ""}
                    disabled={!!skip[a.name] && !same}
                    onChange={(e) => setPw({ ...pw, [a.name]: e.target.value })}
                  />
                </div>
              )}
              {a.kind === "person" && same && people[0] && a.name !== people[0].name && (
                <span className="text-xs text-[var(--text-muted)]">same password as {people[0].name}</span>
              )}
            </div>
          ))}
          {people.length === 2 && (
            <label className="inline-flex items-center gap-2 text-xs">
              <input type="checkbox" checked={same} onChange={(e) => setSame(e.target.checked)} />
              Use the same password for both
            </label>
          )}
          <FieldError message={error ?? undefined} />
          <div className="flex items-center gap-2">
            <Button variant="primary" size="sm" disabled={chosen.length === 0 || lacking.length > 0 || create.isPending} onClick={() => create.mutate()}>
              {create.isPending ? "Creating…" : `Create ${chosen.length}`}
            </Button>
            {lacking.length > 0 && <span className="text-xs text-[var(--text-muted)]">Enter a password for {lacking.map((a) => a.name).join(" and ")}.</span>}
          </div>
        </CardBody>
      </Card>
    </>
  );
}
