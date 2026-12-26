// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowLeft, CheckCircle2, Edit3, Rocket, Save, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { GroupChip, describe, type GroupStatus } from "./FunctionGroups";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse } from "../../api/types";
import { LazyCodeEditor, parseServerDiagnostics, type EditorDiagnostic } from "../../components/editor/LazyCodeEditor";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label, Select, Textarea } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";

export interface FunctionEntry {
  name: string;
  severity?: string;
  description?: string;
  args?: Array<{ name: string; type?: string; required?: boolean }>;
}

export interface FunctionDeployment {
  action_group: string;
  name?: string;
  os?: string;
  version: number;
  sha256?: string;
  deployed_by?: string;
  deployed_ms?: number;
}

export interface FunctionFileRecord {
  name: string;
  os: string;
  version: number;
  content?: string;
  sha256?: string;
  functions?: FunctionEntry[];
  severity: string;
  state: string;
  note?: string;
  created_by: string;
  created_ms: number;
  review_by?: string;
  review_note?: string;
  review_ms?: number;
  deployed?: FunctionDeployment[];
}

export interface ValidationCheck {
  valid: boolean;
  errors: string[];
  warnings: string[];
  severity?: string;
  functions?: FunctionEntry[];
  title?: string;
  books?: string[];
}

interface FunctionDetailResponse {
  file: FunctionFileRecord;
  versions: FunctionFileRecord[];
  groups?: GroupStatus[];
}

interface ActionGroupSummary {
  name: string;
  os: string;
  description?: string;
  tags?: string[];
  functions: Array<{
    action_group: string;
    name: string;
    os: string;
    version: number;
    deployed_by?: string;
    deployed_ms?: number;
  }>;
}

interface GroupsResponse {
  groups: ActionGroupSummary[];
}

interface FunctionRequestsResponse {
  requests: Array<{ id: string; title: string; status: string }>;
}

interface UndeployDryRunResponse {
  group: string;
  dry_run: boolean;
  removed: number;
  files: Array<{ name: string; os: string; version: number; ok: boolean; used_by: string[] }>;
}

interface DeleteFunctionDryRunResponse {
  name: string;
  os: string;
  versions: number;
  deployed_to: string[];
  pending_requests: string[];
  used_by: string[];
}

const DEFAULT_FUNCTION_YAML = `my_function:
  description: "What it does"
  type: shell
  severity: normal
  timeout: 10
  args: []
  command: |
    uptime
  parser: single_value
  returns: string
`;

const OS_OPTIONS = ["linux", "darwin", "windows"] as const;

export function UndeployFunctionDialog({
  target,
  onClose,
  onCompleted,
}: {
  target: { os: string; name: string; group: string } | null;
  onClose: () => void;
  onCompleted: () => void;
}) {
  const toast = useToast();
  const [force, setForce] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setForce(false);
    setError(null);
  }, [target]);

  const dryRun = useQuery({
    queryKey: ["undeploy-dry-run", target?.group, target?.name],
    queryFn: () =>
      api.post<UndeployDryRunResponse>(
        `/api/action-groups/${encodeURIComponent(target!.group)}/undeploy`,
        { names: [target!.name], dry_run: true },
      ),
    enabled: !!target,
  });

  const usedBy = useMemo(() => {
    if (!target || !dryRun.data) return [];
    const entry = dryRun.data.files.find((f) => f.name === target.name);
    return entry?.used_by ?? [];
  }, [dryRun.data, target]);

  const undeployMut = useMutation({
    mutationFn: async () => {
      if (!target) return;
      await api.post(`/api/functions/${encodeURIComponent(target.os)}/${encodeURIComponent(target.name)}/undeploy`, {
        action_group: target.group,
        force,
      });
    },
    onSuccess: () => {
      toast.push(`Undeployed ${target?.name} from ${target?.group}.`, "ok");
      onCompleted();
      onClose();
    },
    onError: (err) => {
      setError(err instanceof Error ? err.message : "Failed to undeploy function file.");
    },
  });

  const handleConfirm = () => {
    setError(null);
    if (usedBy.length > 0 && !force) {
      setError(`Not removed: ${usedBy.join(", ")} still import ${target?.name}. Check "Remove anyway" to proceed.`);
      return;
    }
    undeployMut.mutate();
  };

  return (
    <Dialog
      open={!!target}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={target ? `Undeploy ${target.name} from ${target.group}?` : "Undeploy function"}
      description="Hosts in this group lose these functions at the next sync. The file and its versions remain stored."
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={undeployMut.isPending}>
            Cancel
          </Button>
          <Button
            variant="danger"
            onClick={handleConfirm}
            disabled={dryRun.isLoading || undeployMut.isPending}
          >
            {undeployMut.isPending ? "Undeploying..." : "Undeploy"}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm text-[var(--text-secondary)]">
        {dryRun.isLoading && <Skeleton className="h-16 w-full" />}
        {dryRun.isError && (
          <FieldError message={dryRun.error instanceof Error ? dryRun.error.message : "Could not check dependencies."} />
        )}
        {!dryRun.isLoading && usedBy.length > 0 && (
          <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] p-3 text-xs text-[var(--text-primary)] space-y-2">
            <div className="flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 text-[var(--warn)] shrink-0 mt-0.5" />
              <div>
                Host books still import <code className="font-mono font-semibold">{target?.name}</code>:{" "}
                {usedBy.map((book, idx) => (
                  <span key={book}>
                    {idx > 0 && ", "}
                    <a
                      href={`#books/${encodeURIComponent(book)}`}
                      onClick={(e) => {
                        e.preventDefault();
                        onClose();
                        navigate(`#books/${encodeURIComponent(book)}`);
                      }}
                      className="font-medium text-[var(--accent)] underline hover:opacity-80"
                    >
                      {book}
                    </a>
                  </span>
                ))}
                . Update those books first, or remove anyway.
              </div>
            </div>
            <label className="flex items-start gap-2 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={force}
                onChange={(e) => setForce(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                <strong>Remove anyway</strong>: these books will fail on <strong>{target?.group}</strong> hosts until
                deployed again.
              </span>
            </label>
          </div>
        )}
        <FieldError message={error} />
      </div>
    </Dialog>
  );
}

export function DeleteFunctionDialog({
  target,
  onClose,
  onDeleted,
}: {
  target: { os: string; name: string } | null;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const toast = useToast();
  const [force, setForce] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setForce(false);
    setError(null);
  }, [target]);

  const dryRun = useQuery({
    queryKey: ["delete-function-dry-run", target?.os, target?.name],
    queryFn: () =>
      api.del<DeleteFunctionDryRunResponse>(
        `/api/functions/${encodeURIComponent(target!.os)}/${encodeURIComponent(target!.name)}?dry_run=true`,
      ),
    enabled: !!target,
  });

  const deleteMut = useMutation({
    mutationFn: async () => {
      if (!target) return;
      const qs = force ? "?force=true" : "";
      await api.del(`/api/functions/${encodeURIComponent(target.os)}/${encodeURIComponent(target.name)}${qs}`);
    },
    onSuccess: () => {
      toast.push(`Deleted ${target?.os}/${target?.name}.`, "ok");
      onDeleted();
      onClose();
    },
    onError: (err) => {
      setError(err instanceof Error ? err.message : "Failed to delete function file.");
    },
  });

  const pre = dryRun.data;
  const blockedByDeploy = (pre?.deployed_to?.length ?? 0) > 0;
  const blockedByPending = (pre?.pending_requests?.length ?? 0) > 0;
  const blocked = blockedByDeploy || blockedByPending;
  const usedBy = pre?.used_by ?? [];

  const handleConfirm = () => {
    setError(null);
    if (blocked) return;
    if (usedBy.length > 0 && !force) {
      setError(`Not deleted: ${usedBy.join(", ")} still import ${target?.name}. Check "Delete anyway" to proceed.`);
      return;
    }
    deleteMut.mutate();
  };

  return (
    <Dialog
      open={!!target}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={target ? `Delete ${target.os}/${target.name}?` : "Delete function file"}
      description="Permanently deletes the function file and all of its versions from VSERV."
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={deleteMut.isPending}>
            Cancel
          </Button>
          <Button
            variant="danger"
            onClick={handleConfirm}
            disabled={dryRun.isLoading || dryRun.isError || blocked || deleteMut.isPending}
          >
            {deleteMut.isPending ? "Deleting..." : "Delete"}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm text-[var(--text-secondary)]">
        {dryRun.isLoading && <Skeleton className="h-16 w-full" />}
        {dryRun.isError && (
          <FieldError message={dryRun.error instanceof Error ? dryRun.error.message : "Dependency check failed."} />
        )}
        {pre && (
          <>
            <p className="m-0 text-xs leading-relaxed">
              Removes <strong>{target?.name}</strong> and{" "}
              <strong>
                all {pre.versions} version{pre.versions === 1 ? "" : "s"}
              </strong>{" "}
              from VSERV. This cannot be undone; Audit keeps the record.
            </p>
            {blockedByDeploy && (
              <div className="rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)] p-3 text-xs text-[var(--danger)]">
                Still deployed to <strong>{pre.deployed_to.join(", ")}</strong>. Undeploy it from every action group
                before deleting.
              </div>
            )}
            {blockedByPending && (
              <div className="rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)] p-3 text-xs text-[var(--danger)]">
                A deploy request for <strong>{target?.name}</strong> is waiting (
                <a
                  href="#requests"
                  onClick={(e) => {
                    e.preventDefault();
                    onClose();
                    navigate("#requests");
                  }}
                  className="underline font-medium"
                >
                  view Decisions
                </a>
                ). Decide or cancel it first.
              </div>
            )}
            {!blocked && usedBy.length > 0 && (
              <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] p-3 text-xs text-[var(--text-primary)] space-y-2">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="h-4 w-4 text-[var(--warn)] shrink-0 mt-0.5" />
                  <div>
                    Host books still import <code className="font-mono font-semibold">{target?.name}</code>:{" "}
                    {usedBy.map((book, idx) => (
                      <span key={book}>
                        {idx > 0 && ", "}
                        <a
                          href={`#books/${encodeURIComponent(book)}`}
                          onClick={(e) => {
                            e.preventDefault();
                            onClose();
                            navigate(`#books/${encodeURIComponent(book)}`);
                          }}
                          className="font-medium text-[var(--accent)] underline hover:opacity-80"
                        >
                          {book}
                        </a>
                      </span>
                    ))}
                    . They cannot run until this file is back.
                  </div>
                </div>
                <label className="flex items-start gap-2 cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={force}
                    onChange={(e) => setForce(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <strong>Delete anyway</strong>
                  </span>
                </label>
              </div>
            )}
          </>
        )}
        <FieldError message={error} />
      </div>
    </Dialog>
  );
}

export interface FunctionDetailPageProps {
  me: MeResponse;
  mode: "new" | "detail";
  os?: string;
  name?: string;
  version?: number;
}

export function FunctionDetailPage({ me, mode, os, name, version }: FunctionDetailPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const canWrite = me.permissions.includes("function.write");
  const canRequestDeploy = me.permissions.includes("deploy.request");
  const canUndeploy = me.permissions.includes("function.undeploy");
  const canDelete = me.permissions.includes("function.delete");

  const [editing, setEditing] = useState(mode === "new");
  const [formName, setFormName] = useState(name ?? "");
  const [formOs, setFormOs] = useState(os ?? "linux");
  const [formNote, setFormNote] = useState("");
  const [formContent, setFormContent] = useState(mode === "new" ? DEFAULT_FUNCTION_YAML : "");
  const [checkResult, setCheckResult] = useState<ValidationCheck | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const [deployOpen, setDeployOpen] = useState(false);
  const [deployGroup, setDeployGroup] = useState("");
  const [deployFnReq, setDeployFnReq] = useState("");
  const [deployPurpose, setDeployPurpose] = useState("");
  const [deployError, setDeployError] = useState<string | null>(null);

  const [undeployGroup, setUndeployGroup] = useState<string | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);

  useEffect(() => {
    setEditing(mode === "new");
    setCheckResult(null);
    setFormError(null);
    if (mode === "new") {
      setFormName("");
      setFormOs("linux");
      setFormNote("");
      setFormContent(DEFAULT_FUNCTION_YAML);
    }
  }, [mode, os, name, version]);

  const detailQuery = useQuery({
    queryKey: ["function-detail", os, name, version ?? "latest"],
    queryFn: () => {
      const qs = version ? `?version=${version}` : "";
      return api.get<FunctionDetailResponse>(
        `/api/functions/${encodeURIComponent(os!)}/${encodeURIComponent(name!)}${qs}`,
      );
    },
    enabled: mode === "detail" && !!os && !!name,
  });

  const groupsQuery = useQuery({
    queryKey: ["groups"],
    queryFn: () => api.get<GroupsResponse>("/api/groups"),
    enabled: mode === "detail",
  });

  const fnReqsQuery = useQuery({
    queryKey: ["function-requests-open", os],
    queryFn: () => api.get<FunctionRequestsResponse>(`/api/function-requests?status=open,claimed&os=${encodeURIComponent(os!)}`),
    enabled: deployOpen && !!os,
  });

  const file = detailQuery.data?.file;
  const versions = detailQuery.data?.versions ?? [];
  const groupStatus = detailQuery.data?.groups ?? [];
  const openDeploy = (group: string) => {
    setDeployError(null);
    setDeployPurpose("");
    setDeployFnReq("");
    setDeployGroup(group);
    setDeployOpen(true);
  };
  // #functions/<os>/<name>?deploy=<group> (from Host Functions' group view) opens the request for it.
  const askedGroup = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("deploy");
  useEffect(() => {
    if (askedGroup && file && canRequestDeploy) {
      openDeploy(askedGroup);
      window.history.replaceState(null, "", window.location.hash.split("?")[0]);
    }
  }, [askedGroup, !!file]);

  const deployedGroups = useMemo(() => {
    if (!groupsQuery.data || !os || !name) return [];
    return groupsQuery.data.groups
      .flatMap((g) => g.functions || [])
      .filter((d) => d.name === name && d.os === os);
  }, [groupsQuery.data, os, name]);

  const matchingOsGroups = useMemo(() => {
    if (!groupsQuery.data || !os) return [];
    return groupsQuery.data.groups.filter((g) => g.os === os);
  }, [groupsQuery.data, os]);

  useEffect(() => {
    if (deployOpen && matchingOsGroups.length > 0 && !deployGroup) {
      setDeployGroup(matchingOsGroups[0].name);
    }
  }, [deployOpen, matchingOsGroups, deployGroup]);

  const diagnostics: EditorDiagnostic[] = useMemo(() => {
    if (!checkResult) return [];
    return parseServerDiagnostics(checkResult.errors, checkResult.warnings);
  }, [checkResult]);

  const validateMut = useMutation({
    mutationFn: () =>
      api.post<ValidationCheck>("/api/functions/validate", {
        name: formName.trim(),
        content: formContent,
      }),
    onSuccess: (res) => {
      setCheckResult(res);
      setFormError(null);
    },
    onError: (err) => {
      setFormError(err instanceof Error ? err.message : "Validation failed.");
    },
  });

  const saveMut = useMutation({
    mutationFn: () =>
      api.post<{ name: string; os: string; version: number; state: string; check?: ValidationCheck }>("/api/functions", {
        name: formName.trim(),
        os: formOs,
        content: formContent,
        note: formNote.trim(),
      }),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ["functions"] });
      void qc.invalidateQueries({ queryKey: ["function-detail", res.os, res.name] });
      toast.push(`Saved ${res.os}/${res.name} v${res.version} as draft.`, "ok");
      setEditing(false);
      navigate(`#functions/${encodeURIComponent(res.os)}/${encodeURIComponent(res.name)}/${res.version}`);
    },
    onError: (err) => {
      setFormError(err instanceof Error ? err.message : "Save failed.");
    },
  });

  const deployMut = useMutation({
    mutationFn: async () => {
      if (!file || !os || !name) return null;
      const cur = deployedGroups.find((d) => d.action_group === deployGroup);
      return api.post<{ id: string }>("/api/deploy-requests", {
        name,
        os,
        version: file.version,
        base_version: cur ? cur.version : 0,
        action_group: deployGroup,
        function_request: deployFnReq,
        purpose: deployPurpose.trim(),
      });
    },
    onSuccess: (res) => {
      if (!res) return;
      toast.push("Deploy request created.", "ok");
      setDeployOpen(false);
      navigate(`#requests/deploy/${encodeURIComponent(res.id)}`);
    },
    onError: (err) => {
      setDeployError(err instanceof Error ? err.message : "Deploy request failed.");
    },
  });

  const startEditNewVersion = () => {
    if (!file) return;
    setFormName(file.name);
    setFormOs(file.os);
    setFormNote("");
    setFormContent(file.content || "");
    setCheckResult(null);
    setFormError(null);
    setEditing(true);
  };

  if (mode === "detail" && detailQuery.isLoading) {
    return (
      <PageLayout archetype="fluid" className="space-y-4">
        <Skeleton className="h-16 w-full rounded-xl" />
        <Skeleton className="h-96 w-full rounded-xl" />
      </PageLayout>
    );
  }

  if (mode === "detail" && (detailQuery.isError || !file)) {
    return (
      <PageLayout archetype="fluid">
        <EmptyState
          title="Function file not found"
          description={detailQuery.error instanceof Error ? detailQuery.error.message : "Could not load function file."}
          action={<Button onClick={() => navigate("#functions")}>Back to Host Functions</Button>}
        />
      </PageLayout>
    );
  }

  // Editor mode (new file or editing a new version of an existing file)
  if (editing) {
    const isNew = mode === "new";
    return (
      <PageLayout archetype="fluid" className="space-y-4" data-testid="function-editor">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-3">
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  if (isNew) navigate("#functions");
                  else setEditing(false);
                }}
              >
                <ArrowLeft className="h-4 w-4" />
                Back
              </Button>
              <CardTitle>{isNew ? "New function file" : `New version of ${formOs}/${formName}`}</CardTitle>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => validateMut.mutate()}
                disabled={validateMut.isPending}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {validateMut.isPending ? "Validating..." : "Validate"}
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={() => {
                  setFormError(null);
                  if (!formName.trim()) {
                    setFormError("Import name is required.");
                    return;
                  }
                  saveMut.mutate();
                }}
                disabled={saveMut.isPending}
              >
                <Save className="h-3.5 w-3.5" />
                {saveMut.isPending ? "Saving..." : "Save as draft"}
              </Button>
            </div>
          </CardHeader>
          <CardBody className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              <div className="sm:col-span-4">
                <Label htmlFor="fn-name">Import name</Label>
                <Input
                  id="fn-name"
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                  readOnly={!isNew}
                  placeholder="e.g. mysql_ops"
                />
              </div>
              <div className="sm:col-span-3">
                <Label htmlFor="fn-os">OS</Label>
                <Select
                  id="fn-os"
                  value={formOs}
                  onChange={(e) => setFormOs(e.target.value)}
                  disabled={!isNew}
                >
                  {OS_OPTIONS.map((o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="sm:col-span-5">
                <Label htmlFor="fn-note">Change note</Label>
                <Input
                  id="fn-note"
                  value={formNote}
                  onChange={(e) => setFormNote(e.target.value)}
                  placeholder="What changed in this version"
                />
              </div>
            </div>

            <div>
              <Label>YAML definition</Label>
              <LazyCodeEditor
                dirty={
                  formName !== (file?.name ?? "") || formOs !== (file?.os ?? "linux") ||
                  !!formNote || formContent !== (file?.content ?? DEFAULT_FUNCTION_YAML)
                }
                value={formContent}
                onChange={setFormContent}
                language="yaml"
                diagnostics={diagnostics}
                minHeight="360px"
                ariaLabel="Function YAML editor"
              />
            </div>

            {checkResult && <ValidationBanner check={checkResult} />}
            <FieldError message={formError} />
          </CardBody>
        </Card>
      </PageLayout>
    );
  }

  // Detail read-only view
  const fnList = Array.isArray(file?.functions) ? file.functions : [];

  return (
    <PageLayout archetype="fluid" className="space-y-4" data-testid="function-detail-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <Button variant="ghost" size="sm" onClick={() => navigate("#functions")}>
            <ArrowLeft className="h-4 w-4" />
            All functions
          </Button>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-lg font-semibold text-[var(--text-primary)] m-0 font-mono truncate">
                {file!.os}/{file!.name}
              </h1>
              <Badge tone="neutral">v{file!.version}</Badge>
              <StatePill state={file!.state} />
              <SeverityPill severity={file!.severity} />
            </div>
            <p className="text-xs text-[var(--text-muted)] m-0 mt-0.5">
              by {file!.created_by} · {ago(file!.created_ms)}
              {file!.note ? ` · ${file!.note}` : ""}
              {file!.review_by ? ` · reviewed by ${file!.review_by} ${ago(file!.review_ms)}` : ""}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canRequestDeploy && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                openDeploy(matchingOsGroups[0]?.name ?? "");
              }}
            >
              <Rocket className="h-3.5 w-3.5" />
              Request deploy…
            </Button>
          )}
          {canWrite && (
            <Button variant="secondary" size="sm" onClick={startEditNewVersion}>
              <Edit3 className="h-3.5 w-3.5" />
              Edit (new version)
            </Button>
          )}
          {canDelete && deployedGroups.length === 0 && (
            <Button variant="danger" size="sm" onClick={() => setDeleteOpen(true)}>
              <Trash2 className="h-3.5 w-3.5" />
              Delete…
            </Button>
          )}
        </div>
      </div>

      {groupStatus.some((g) => g.status === "pending") && (
        <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] px-3.5 py-2 text-xs text-[var(--text-primary)]">
          A deploy request for this file is waiting for a supervisor.{" "}
          <button
            type="button"
            className="font-semibold text-[var(--accent)] underline cursor-pointer"
            onClick={() => navigate("#requests")}
          >
            Open Requests
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>YAML Source (v{file!.version})</CardTitle>
              {file!.sha256 && (
                <span className="font-mono text-[11px] text-[var(--text-muted)]" title={file!.sha256}>
                  sha256:{file!.sha256.slice(0, 12)}
                </span>
              )}
            </CardHeader>
            <CardBody>
              <LazyCodeEditor
                value={file!.content || ""}
                language="yaml"
                readOnly
                minHeight="360px"
                ariaLabel="Function YAML viewer"
              />
            </CardBody>
          </Card>
        </div>

        <div className="lg:col-span-4 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Functions ({fnList.length})</CardTitle>
            </CardHeader>
            <CardBody className="p-0">
              {fnList.length === 0 ? (
                <p className="p-4 text-xs text-[var(--text-muted)] m-0">No functions parsed.</p>
              ) : (
                <ul className="divide-y divide-[var(--border-default)] m-0 p-0 list-none">
                  {fnList.map((fn) => (
                    <li key={fn.name} className="px-4 py-2.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <code className="font-mono text-xs font-semibold text-[var(--text-primary)]">{fn.name}</code>
                        <SeverityPill severity={fn.severity} />
                      </div>
                      {fn.description && <p className="text-xs text-[var(--text-muted)] m-0">{fn.description}</p>}
                    </li>
                  ))}
                </ul>
              )}
            </CardBody>
          </Card>

          <Card data-testid="function-groups">
            <CardHeader>
              <CardTitle>Action groups ({groupStatus.length})</CardTitle>
            </CardHeader>
            <CardBody className="p-0">
              {groupStatus.length === 0 ? (
                <p className="p-4 text-xs text-[var(--text-muted)] m-0">No action group for {file!.os} yet.</p>
              ) : (
                <ul className="divide-y divide-[var(--border-default)] m-0 p-0 list-none">
                  {groupStatus.map((g) => (
                    <li key={g.action_group} className="flex items-center justify-between gap-2 px-4 py-2.5">
                      <div className="min-w-0 space-y-0.5">
                        <GroupChip g={g} />
                        <div className="text-[11px] text-[var(--text-muted)]">{describe(g)}</div>
                      </div>
                      <div className="flex shrink-0 gap-1">
                        {canRequestDeploy && g.status !== "pending" && file!.version > (g.deployed?.version ?? 0) && (
                          <Button variant="secondary" size="sm" onClick={() => openDeploy(g.action_group)}>
                            Request deploy
                          </Button>
                        )}
                        {canUndeploy && g.deployed && (
                          <Button variant="secondary" size="sm" onClick={() => setUndeployGroup(g.action_group)}>
                            Undeploy
                          </Button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Versions ({versions.length})</CardTitle>
            </CardHeader>
            <CardBody className="p-0">
              <ul className="divide-y divide-[var(--border-default)] m-0 p-0 list-none">
                {versions.map((v) => {
                  const active = v.version === file!.version;
                  return (
                    <li
                      key={v.version}
                      className={`flex items-center justify-between gap-2 px-4 py-2 text-xs ${
                        active ? "bg-[var(--accent-soft)]/50" : ""
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          navigate(
                            `#functions/${encodeURIComponent(file!.os)}/${encodeURIComponent(file!.name)}/${v.version}`,
                          )
                        }
                        className="font-mono font-semibold text-[var(--accent)] hover:underline cursor-pointer"
                      >
                        v{v.version}
                      </button>
                      <StatePill state={v.state} />
                      <span className="text-[11px] text-[var(--text-muted)] truncate">
                        {v.created_by} · {ago(v.created_ms)}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </CardBody>
          </Card>
        </div>
      </div>

      {/* Request Deploy Dialog */}
      <Dialog
        open={deployOpen}
        onOpenChange={setDeployOpen}
        title={`Request deploy of ${file!.name} v${file!.version}`}
        description="A supervisor decides. Approving deploys this version to the selected action group."
        footer={
          <>
            <Button variant="secondary" onClick={() => setDeployOpen(false)} disabled={deployMut.isPending}>
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                setDeployError(null);
                if (!deployGroup) {
                  setDeployError(`No action group for ${file!.os} exists yet. Create one in Action Groups first.`);
                  return;
                }
                if (!deployPurpose.trim()) {
                  setDeployError("Purpose is required.");
                  return;
                }
                deployMut.mutate();
              }}
              disabled={deployMut.isPending || matchingOsGroups.length === 0}
            >
              {deployMut.isPending ? "Submitting..." : "Request deploy"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {matchingOsGroups.length === 0 ? (
            <FieldError
              message={`No action group for ${file!.os} exists yet. Create one in Action Groups first.`}
            />
          ) : (
            <>
              <div>
                <Label htmlFor="deploy-group">Action group ({file!.os})</Label>
                <Select
                  id="deploy-group"
                  value={deployGroup}
                  onChange={(e) => setDeployGroup(e.target.value)}
                >
                  {matchingOsGroups.map((g) => (
                    <option key={g.name} value={g.name}>
                      {g.name}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="deploy-fn-req">Fulfils function request (optional)</Label>
                <Select
                  id="deploy-fn-req"
                  value={deployFnReq}
                  onChange={(e) => setDeployFnReq(e.target.value)}
                >
                  <option value="">(none)</option>
                  {(fnReqsQuery.data?.requests ?? []).map((req) => (
                    <option key={req.id} value={req.id}>
                      {req.title} · {req.status}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="deploy-purpose">Purpose</Label>
                <Textarea
                  id="deploy-purpose"
                  rows={3}
                  value={deployPurpose}
                  onChange={(e) => setDeployPurpose(e.target.value)}
                  placeholder="Why this version should run in this group"
                />
              </div>
            </>
          )}
          <FieldError message={deployError} />
        </div>
      </Dialog>

      <UndeployFunctionDialog
        target={undeployGroup ? { os: file!.os, name: file!.name, group: undeployGroup } : null}
        onClose={() => setUndeployGroup(null)}
        onCompleted={() => {
          void qc.invalidateQueries({ queryKey: ["groups"] });
          void qc.invalidateQueries({ queryKey: ["functions"] });
          void qc.invalidateQueries({ queryKey: ["function-detail", file!.os, file!.name] });
        }}
      />

      <DeleteFunctionDialog
        target={deleteOpen ? { os: file!.os, name: file!.name } : null}
        onClose={() => setDeleteOpen(false)}
        onDeleted={() => {
          void qc.invalidateQueries({ queryKey: ["functions"] });
          navigate("#functions");
        }}
      />
    </PageLayout>
  );
}

export function ValidationBanner({ check }: { check: ValidationCheck }) {
  const diags = parseServerDiagnostics(check.errors, check.warnings);
  if (check.valid && diags.length === 0) {
    return (
      <div
        data-testid="validation-banner"
        className="flex items-center gap-2 rounded-lg border border-[var(--ok)]/40 bg-[var(--ok-soft)] px-3 py-2 text-xs font-medium text-[var(--ok)]"
      >
        <CheckCircle2 className="h-4 w-4 shrink-0" />
        <span>Valid{check.severity ? ` · severity: ${check.severity}` : ""}</span>
      </div>
    );
  }
  return (
    <div
      data-testid="validation-banner"
      className="space-y-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 text-xs"
    >
      {check.valid && (
        <div className="flex items-center gap-1.5 font-medium text-[var(--ok)]">
          <CheckCircle2 className="h-3.5 w-3.5" />
          <span>Valid with warnings</span>
        </div>
      )}
      {diags.map((d, idx) => (
        <div
          key={`${d.severity}-${d.line}-${d.col}-${idx}`}
          className={d.severity === "error" ? "text-[var(--danger)] font-mono" : "text-[var(--warn)] font-mono"}
        >
          <span className="font-semibold">
            L{d.line}:{d.col}
          </span>{" "}
          [{d.severity}] {d.message}
        </div>
      ))}
    </div>
  );
}
