// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { History, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../../api/client";
import type { MeResponse } from "../../../api/types";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, Skeleton } from "../../../components/ui/Card";
import { ConfirmDialog } from "../../../components/ui/Dialog";
import { FieldError, Input, Label, Select } from "../../../components/ui/Input";
import { useToast } from "../../../components/ui/Toast";
import { when } from "../../../lib/format";

interface GeneralSettingsResponse {
  approval_free_max: string;
  approval_free_ceiling: string;
  levels: string[];
  language: string;
  languages: Array<{ code: string; name: string }>;
  host_auto_remove_hours: number;
  run_keep_days: number;
  audit_keep_days: number;
  /** Days revoked MCP tokens are kept; null follows the audit log days. */
  token_revoked_keep_days?: number | null;
  retention_last_sweep: RetentionSweep | null;
  can_edit: boolean;
}

interface RetentionSweep {
  ms: number;
  book_runs: number;
  flow_runs: number;
  page_runs: number;
  approvals: number;
  audit: number;
  files: number;
}

const KEEP_MAX = 3650;

interface ConfigHistoryEntry {
  id: number;
  key: string;
  value: unknown;
  by: string;
  ms: number;
  note: string;
}

export function GeneralPage(_props: { me: MeResponse }) {
  const qc = useQueryClient();
  const toast = useToast();

  const [language, setLanguage] = useState("en");
  const [freeMax, setFreeMax] = useState("minor");
  const [autoRemoveHours, setAutoRemoveHours] = useState(0);
  const [runKeepDays, setRunKeepDays] = useState("90");
  const [auditKeepDays, setAuditKeepDays] = useState("365");
  const [tokenKeepDays, setTokenKeepDays] = useState("");
  const [keepBusy, setKeepBusy] = useState(false);
  const [keepErr, setKeepErr] = useState<string | null>(null);

  const [langBusy, setLangBusy] = useState(false);
  const [langErr, setLangErr] = useState<string | null>(null);
  const [freeBusy, setFreeBusy] = useState(false);
  const [freeErr, setFreeErr] = useState<string | null>(null);
  const [harBusy, setHarBusy] = useState(false);
  const [harErr, setHarErr] = useState<string | null>(null);

  const [revertTarget, setRevertTarget] = useState<ConfigHistoryEntry | null>(null);
  const [revertBusy, setRevertBusy] = useState(false);

  const settingsQ = useQuery({
    queryKey: ["governance", "settings"],
    queryFn: () => api.get<GeneralSettingsResponse>("/api/settings"),
  });

  const historyQ = useQuery({
    queryKey: ["governance", "config-history", "all"],
    queryFn: () =>
      api
        .get<{ history: ConfigHistoryEntry[] }>("/api/config-history")
        .catch(() => ({ history: [] as ConfigHistoryEntry[] })),
  });

  useEffect(() => {
    if (settingsQ.data) {
      setLanguage(settingsQ.data.language);
      setFreeMax(settingsQ.data.approval_free_max);
      setAutoRemoveHours(settingsQ.data.host_auto_remove_hours);
      setRunKeepDays(String(settingsQ.data.run_keep_days));
      setAuditKeepDays(String(settingsQ.data.audit_keep_days));
      setTokenKeepDays(settingsQ.data.token_revoked_keep_days == null ? "" : String(settingsQ.data.token_revoked_keep_days));
    }
  }, [settingsQ.data]);

  function refresh() {
    void qc.invalidateQueries({ queryKey: ["governance", "settings"] });
    void qc.invalidateQueries({ queryKey: ["governance", "config-history"] });
  }

  async function saveLanguage() {
    setLangBusy(true);
    setLangErr(null);
    try {
      await api.put("/api/settings", { language });
      toast.push("Content language saved.", "ok");
      refresh();
    } catch (e) {
      setLangErr(e instanceof Error ? e.message : "Failed to save language");
    } finally {
      setLangBusy(false);
    }
  }

  async function saveFreeMax() {
    setFreeBusy(true);
    setFreeErr(null);
    try {
      await api.put("/api/settings", { approval_free_max: freeMax });
      toast.push("Approval-free severity saved.", "ok");
      refresh();
    } catch (e) {
      setFreeErr(e instanceof Error ? e.message : "Failed to save severity setting");
    } finally {
      setFreeBusy(false);
    }
  }

  async function saveAutoRemove() {
    setHarBusy(true);
    setHarErr(null);
    try {
      await api.put("/api/settings", { host_auto_remove_hours: Number(autoRemoveHours || 0) });
      toast.push("Inactive host removal policy saved.", "ok");
      refresh();
    } catch (e) {
      setHarErr(e instanceof Error ? e.message : "Failed to save inactive host policy");
    } finally {
      setHarBusy(false);
    }
  }

  async function saveRetention() {
    const ok = (v: string) => /^\d+$/.test(v) && Number(v) <= KEEP_MAX;
    if (!ok(runKeepDays) || !ok(auditKeepDays) || (tokenKeepDays !== "" && !ok(tokenKeepDays))) {
      setKeepErr(`Days must be whole numbers from 0 to ${KEEP_MAX}.`);
      return;
    }
    setKeepBusy(true);
    setKeepErr(null);
    try {
      await api.put("/api/settings", {
        run_keep_days: Number(runKeepDays),
        audit_keep_days: Number(auditKeepDays),
        // Empty follows the audit log days.
        token_revoked_keep_days: tokenKeepDays === "" ? -1 : Number(tokenKeepDays),
      });
      toast.push("Data retention saved.", "ok");
      refresh();
    } catch (e) {
      setKeepErr(e instanceof Error ? e.message : "Failed to save data retention");
    } finally {
      setKeepBusy(false);
    }
  }

  async function handleConfirmRevert() {
    if (!revertTarget) return;
    setRevertBusy(true);
    try {
      await api.post(`/api/config-history/${revertTarget.id}/revert`);
      toast.push(`Reverted ${revertTarget.key} to #${revertTarget.id}.`, "ok");
      setRevertTarget(null);
      refresh();
    } catch (e) {
      toast.push(e instanceof Error ? e.message : "Failed to revert configuration", "error");
    } finally {
      setRevertBusy(false);
    }
  }

  if (settingsQ.isLoading) {
    return (
      <Card>
        <CardBody className="space-y-3">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-20 w-full" />
        </CardBody>
      </Card>
    );
  }

  if (settingsQ.isError || !settingsQ.data) {
    return (
      <Card>
        <CardBody>
          <FieldError
            message={
              settingsQ.error instanceof Error
                ? settingsQ.error.message
                : "Failed to load general settings."
            }
          />
        </CardBody>
      </Card>
    );
  }

  const st = settingsQ.data;
  const levels = st.levels ?? ["normal", "minor", "warning", "major", "critical"];
  const ceilIdx = levels.indexOf(st.approval_free_ceiling);
  const allowedLevels = ceilIdx >= 0 ? levels.slice(0, ceilIdx + 1) : levels;
  const history = historyQ.data?.history ?? [];
  const sweep = st.retention_last_sweep;

  return (
    <div className="virca-sections">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Content language</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Descriptions, comments, step names, log, and report text are written in this language
              by people and AI tools over MCP. Identifiers and code stay English.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="virca-field-row">
            <div className="w-64">
              <Label htmlFor="gen-lang">Language</Label>
              <Select
                id="gen-lang"
                value={language}
                disabled={!st.can_edit}
                onChange={(e) => setLanguage(e.target.value)}
              >
                {st.languages.map((l) => (
                  <option key={l.code} value={l.code}>
                    {l.name} ({l.code})
                  </option>
                ))}
              </Select>
            </div>
            {st.can_edit && (
              <Button variant="primary" onClick={() => void saveLanguage()} disabled={langBusy}>
                {langBusy ? "Saving..." : "Save language"}
              </Button>
            )}
          </div>
          <FieldError message={langErr} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Approval-free maximum severity</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Runs at or below this severity start without waiting for approval (ceiling:{" "}
              <strong>{st.approval_free_ceiling}</strong>).
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="virca-field-row">
            <div className="w-48">
              <Label htmlFor="gen-free-max">Max severity without approval</Label>
              <Select
                id="gen-free-max"
                value={freeMax}
                disabled={!st.can_edit}
                onChange={(e) => setFreeMax(e.target.value)}
              >
                {allowedLevels.map((l) => (
                  <option key={l} value={l}>
                    {l}
                  </option>
                ))}
              </Select>
            </div>
            {st.can_edit && (
              <Button variant="primary" onClick={() => void saveFreeMax()} disabled={freeBusy}>
                {freeBusy ? "Saving..." : "Save"}
              </Button>
            )}
          </div>
          <FieldError message={freeErr} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Inactive hosts</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Hosts silent for this long leave the Hosts list automatically (run history stays). Set
              to 0 to keep them until removed manually.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="virca-field-row">
            <div className="w-56">
              <Label htmlFor="gen-har">Remove after (hours, 0 = never)</Label>
              <Input
                id="gen-har"
                type="number"
                min={0}
                max={8760}
                disabled={!st.can_edit}
                value={autoRemoveHours}
                onChange={(e) => setAutoRemoveHours(Number(e.target.value))}
              />
            </div>
            {st.can_edit && (
              <Button variant="primary" onClick={() => void saveAutoRemove()} disabled={harBusy}>
                {harBusy ? "Saving..." : "Save"}
              </Button>
            )}
          </div>
          <FieldError message={harErr} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Data retention</CardTitle>
            <p className="mt-1 text-xs text-[var(--text-muted)] m-0">
              Finished book, flow and page runs older than this are deleted with their logs and
              files (open runs and runs waiting on approval stay), and audit log rows older than
              their limit. Runs daily; the first sweep is 60 s after VSERV starts.
            </p>
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-48">
              <Label htmlFor="gen-run-keep">Runs (days)</Label>
              <Input
                id="gen-run-keep"
                type="number"
                min={0}
                max={KEEP_MAX}
                disabled={!st.can_edit}
                value={runKeepDays}
                onChange={(e) => setRunKeepDays(e.target.value)}
              />
            </div>
            <div className="w-48">
              <Label htmlFor="gen-audit-keep">Audit log (days)</Label>
              <Input
                id="gen-audit-keep"
                type="number"
                min={0}
                max={KEEP_MAX}
                disabled={!st.can_edit}
                value={auditKeepDays}
                onChange={(e) => setAuditKeepDays(e.target.value)}
              />
            </div>
            <div>
              <Label htmlFor="gen-token-keep">Revoked MCP tokens (days)</Label>
              <Input
                id="gen-token-keep"
                type="number"
                min={0}
                max={KEEP_MAX}
                disabled={!st.can_edit}
                value={tokenKeepDays}
                placeholder={`same as audit log (${auditKeepDays})`}
                onChange={(e) => setTokenKeepDays(e.target.value)}
              />
            </div>
            {st.can_edit && (
              <Button variant="primary" size="sm" onClick={() => void saveRetention()} disabled={keepBusy}>
                {keepBusy ? "Saving..." : "Save"}
              </Button>
            )}
          </div>
          <p className="text-xs text-[var(--text-muted)] m-0">0 = keep forever.</p>
          <p className="text-xs text-[var(--text-muted)] m-0">
            {sweep
              ? `Last sweep ${when(sweep.ms)}: ${sweep.book_runs + sweep.flow_runs + sweep.page_runs} runs, ${sweep.approvals} approvals, ${sweep.audit} audit rows, ${sweep.files} files deleted.`
              : "No sweep yet."}
          </p>
          <FieldError message={keepErr} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-[var(--text-muted)]" />
            <div>
              <CardTitle>Configuration history</CardTitle>
              <p className="mt-0.5 text-xs text-[var(--text-muted)] m-0">
                Recent tracked changes across approval lines, familiarity, and notification rules.
              </p>
            </div>
          </div>
        </CardHeader>
        <CardBody className="p-0">
          {history.length === 0 ? (
            <p className="p-4 text-xs text-[var(--text-muted)] m-0">No configuration snapshots yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="virca-table">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Setting</th>
                    <th>Who</th>
                    <th>Note</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {history.slice(0, 20).map((h) => (
                    <tr key={h.id}>
                      <td className="text-xs text-[var(--text-muted)] whitespace-nowrap">
                        {when(h.ms)}
                      </td>
                      <td>
                        <Badge>{h.key}</Badge>
                      </td>
                      <td>{h.by}</td>
                      <td className="text-[var(--text-secondary)]">{h.note || "—"}</td>
                      <td className="text-right">
                        {st.can_edit && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setRevertTarget(h)}
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            Revert
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      <ConfirmDialog
        open={Boolean(revertTarget)}
        onOpenChange={(v) => {
          if (!v && !revertBusy) setRevertTarget(null);
        }}
        title={revertTarget ? `Revert ${revertTarget.key} to #${revertTarget.id}?` : "Revert setting?"}
        description="This restores the saved snapshot and records a new entry in configuration history."
        confirmLabel="Revert"
        confirmVariant="primary"
        busy={revertBusy}
        onConfirm={handleConfirmRevert}
      />
    </div>
  );
}
