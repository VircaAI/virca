// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  ChevronRight,
  Edit3,
  Play,
  Save,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { MeResponse, SyntaxResponse } from "../../api/types";
import { LazyCodeEditor, parseServerDiagnostics, type EditorDiagnostic } from "../../components/editor/LazyCodeEditor";
import { Badge, SeverityPill, StatePill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { Dialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { ValidationBanner, type ValidationCheck } from "./FunctionDetailPage";
import { ConcurrencyBadge, DurableBadge } from "./DurableBadge";
import { ReviewStateCell, type ReviewState } from "./ReviewState";
import { RunScriptDialog } from "./RunScriptDialog";

export type ScriptKind = "book" | "flow";

export interface ScriptRecord {
  kind: ScriptKind;
  name: string;
  version: number;
  content?: string;
  sha256: string;
  title: string;
  description?: string;
  severity: string;
  valid: boolean;
  last_error?: string;
  created_by: string;
  created_ms: number;
  reviewed?: boolean;
  /** Flows: the current version's review state. */
  review_state?: ReviewState | null;
  durable?: boolean;
  /** Flows: runs at once (@concurrency, default 5). */
  concurrency?: number | null;
}

interface FlowReviewRecord {
  name: string;
  sha256: string;
  review_by: string;
  review_ms: number;
  note?: string;
}

interface RecentRunRecord {
  br_exid?: string;
  fw_exid?: string;
  hostname?: string;
  version: number;
  status: string;
  requester: string;
  created_ms: number;
}

interface ScriptDetailResponse {
  durable?: boolean;
  /** Flows: runs at once (@concurrency, default 5). */
  concurrency?: number | null;
  item: ScriptRecord;
  versions: ScriptRecord[];
  review?: FlowReviewRecord | null;
  review_state?: ReviewState | null;
  review_history?: { id: string; version: number; status: string; assignees: string[]; assign_reason: string; created_ms: number;
    decided_by: string; decided_ms: number; note: string }[] | null;
  runs?: RecentRunRecord[];
  /** Incident response rules with a step that runs this book or flow. */
  used_by_responses?: string[];
}

interface DeleteScriptDryRunResponse {
  name: string;
  kind: ScriptKind;
  versions: number;
  schedules: string[];
  flows: string[];
  responses: string[];
  pending_approvals: number;
}

export const SCRIPT_META: Record<
  ScriptKind,
  {
    title: string;
    one: string;
    label: string;
    langName: string;
    view: "books" | "flows";
    ext: string;
    subtitle: string;
  }
> = {
  book: {
    title: "Host Books",
    one: "host book",
    label: "Host Book",
    langName: "ActionBook",
    view: "books",
    ext: ".book",
    subtitle: "Programmable runbooks (ActionBook) that run on a host. Run one now, schedule it, or call it in a workflow.",
  },
  flow: {
    title: "Workflows",
    one: "workflow",
    label: "Workflow",
    langName: "ActionFlow",
    view: "flows",
    ext: ".flow",
    subtitle: "ActionFlow workflows that orchestrate host books across hosts with steps, conditions, and approvals.",
  },
};

export function DeleteScriptDialog({
  kind,
  name,
  onClose,
  onDeleted,
}: {
  kind: ScriptKind;
  name: string | null;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const toast = useToast();
  const meta = SCRIPT_META[kind];
  const [force, setForce] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setForce(false);
    setError(null);
  }, [kind, name]);

  const dryRun = useQuery({
    queryKey: ["delete-script-dry-run", kind, name],
    queryFn: () =>
      api.del<DeleteScriptDryRunResponse>(`/api/scripts/${kind}/${encodeURIComponent(name!)}?dry_run=true`),
    enabled: !!name,
  });

  const deleteMut = useMutation({
    mutationFn: async () => {
      if (!name) return;
      const qs = force ? "?force=true" : "";
      await api.del(`/api/scripts/${kind}/${encodeURIComponent(name)}${qs}`);
    },
    onSuccess: () => {
      toast.push(`Deleted ${meta.one} ${name}.`, "ok");
      onDeleted();
      onClose();
    },
    onError: (err) => {
      setError(err instanceof Error ? err.message : `Failed to delete ${meta.one}.`);
    },
  });

  const pre = dryRun.data;
  const hasUses = Boolean(
    pre &&
      (pre.schedules.length > 0 ||
        pre.flows.length > 0 ||
        pre.responses.length > 0 ||
        pre.pending_approvals > 0),
  );

  const handleConfirm = () => {
    setError(null);
    if (hasUses && !force) {
      setError(`Not deleted: ${name} is still in use. Check "Delete anyway" to proceed.`);
      return;
    }
    deleteMut.mutate();
  };

  return (
    <Dialog
      open={!!name}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={name ? `Delete ${name}?` : `Delete ${meta.one}`}
      description={`Removes this ${meta.one} and all of its versions. Past runs remain in Runs.`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={deleteMut.isPending}>
            Cancel
          </Button>
          <Button
            variant="danger"
            onClick={handleConfirm}
            disabled={dryRun.isLoading || dryRun.isError || deleteMut.isPending}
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
              Removes <strong>{name}</strong> and{" "}
              <strong>
                all {pre.versions} version{pre.versions === 1 ? "" : "s"}
              </strong>
              . This cannot be undone; Audit keeps the record.
            </p>
            {hasUses && (
              <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] p-3 text-xs text-[var(--text-primary)] space-y-2">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="h-4 w-4 text-[var(--warn)] shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <div>Still referenced by:</div>
                    <ul className="m-0 pl-4 list-disc space-y-0.5">
                      {pre.schedules.length > 0 && (
                        <li>
                          Schedules:{" "}
                          {pre.schedules.map((s, idx) => (
                            <span key={s}>
                              {idx > 0 && ", "}
                              <a
                                href="#schedules"
                                onClick={(e) => {
                                  e.preventDefault();
                                  onClose();
                                  navigate("#schedules");
                                }}
                                className="text-[var(--accent)] underline font-medium"
                              >
                                {s}
                              </a>
                            </span>
                          ))}
                        </li>
                      )}
                      {pre.flows.length > 0 && (
                        <li>
                          Workflows:{" "}
                          {pre.flows.map((f, idx) => (
                            <span key={f}>
                              {idx > 0 && ", "}
                              <a
                                href={`#flows/${encodeURIComponent(f)}`}
                                onClick={(e) => {
                                  e.preventDefault();
                                  onClose();
                                  navigate(`#flows/${encodeURIComponent(f)}`);
                                }}
                                className="text-[var(--accent)] underline font-medium"
                              >
                                {f}
                              </a>
                            </span>
                          ))}
                        </li>
                      )}
                      {pre.responses.length > 0 && (
                        <li>
                          Incident response rules:{" "}
                          {pre.responses.map((r, idx) => (
                            <span key={r}>
                              {idx > 0 && ", "}
                              <a
                                href="#settings/incidentrules"
                                onClick={(e) => {
                                  e.preventDefault();
                                  onClose();
                                  navigate("#settings/incidentrules");
                                }}
                                className="text-[var(--accent)] underline font-medium"
                              >
                                {r}
                              </a>
                            </span>
                          ))}
                        </li>
                      )}
                      {pre.pending_approvals > 0 && (
                        <li>
                          <a
                            href="#approvals"
                            onClick={(e) => {
                              e.preventDefault();
                              onClose();
                              navigate("#approvals");
                            }}
                            className="text-[var(--accent)] underline font-medium"
                          >
                            {pre.pending_approvals} waiting approval{pre.pending_approvals === 1 ? "" : "s"}
                          </a>
                        </li>
                      )}
                    </ul>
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
                    <strong>Delete anyway</strong> (dependent schedules/workflows will fail until updated)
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

export interface ScriptDetailPageProps {
  me: MeResponse;
  kind: ScriptKind;
  mode: "new" | "detail";
  name?: string;
  version?: number;
}

export function ScriptDetailPage({ me, kind, mode, name, version }: ScriptDetailPageProps) {
  const qc = useQueryClient();
  const toast = useToast();
  const meta = SCRIPT_META[kind];

  const canWrite = me.permissions.includes("book.write");
  const canDelete = me.permissions.includes("book.delete");
  const canRun = me.permissions.includes("run.execute");
  const canFlowReview = me.permissions.includes("flow.review");
  const canSelfDecide = me.permissions.includes("self.decide");

  const [editing, setEditing] = useState(mode === "new");
  const [formName, setFormName] = useState(name ?? "");
  const [formContent, setFormContent] = useState("");
  const userEditedRef = useRef(false);
  const [checkResult, setCheckResult] = useState<ValidationCheck | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const [catalogOpen, setCatalogOpen] = useState(mode === "new");
  const [catalogSearch, setCatalogSearch] = useState("");

  const [runOpen, setRunOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [reviewOpen, setReviewOpen] = useState(false);
  const [reviewNote, setReviewNote] = useState("");
  const [reviewError, setReviewError] = useState<string | null>(null);

  useEffect(() => {
    setEditing(mode === "new");
    setCheckResult(null);
    setFormError(null);
    userEditedRef.current = false;
    if (mode === "new") {
      setFormName("");
      setFormContent("");
      setCatalogOpen(true);
    }
  }, [kind, mode, name, version]);

  const syntaxQuery = useQuery({
    queryKey: ["syntax"],
    queryFn: () => api.get<SyntaxResponse>("/api/syntax"),
    staleTime: 60_000,
  });

  // Auto-populate starter template from /api/syntax when creating a new script
  useEffect(() => {
    if (mode !== "new" || userEditedRef.current) return;
    const tpl = syntaxQuery.data?.templates[kind];
    if (tpl && !formContent) {
      setFormContent(tpl);
    }
  }, [mode, kind, syntaxQuery.data, formContent]);

  const detailQuery = useQuery({
    queryKey: ["script-detail", kind, name, version ?? "latest"],
    queryFn: () => {
      const qs = version ? `?version=${version}` : "";
      return api.get<ScriptDetailResponse>(`/api/scripts/${kind}/${encodeURIComponent(name!)}${qs}`);
    },
    enabled: mode === "detail" && !!name,
  });

  const item = detailQuery.data?.item;
  const versions = detailQuery.data?.versions ?? [];
  const review = detailQuery.data?.review ?? null;
  const runs = detailQuery.data?.runs?.slice(0, 10) ?? [];

  const syntaxHints = useMemo(() => {
    const syn = syntaxQuery.data;
    if (!syn) return undefined;
    return {
      builtins: kind === "book" ? syn.book_builtins : syn.flow_builtins,
      functions: syn.functions.map((f) => f.name),
    };
  }, [syntaxQuery.data, kind]);

  const diagnostics: EditorDiagnostic[] = useMemo(() => {
    if (!checkResult) return [];
    return parseServerDiagnostics(checkResult.errors, checkResult.warnings);
  }, [checkResult]);

  const filteredCatalogFns = useMemo(() => {
    const fns = syntaxQuery.data?.functions ?? [];
    const q = catalogSearch.trim().toLowerCase();
    if (!q) return fns;
    return fns.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        f.import.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q),
    );
  }, [syntaxQuery.data, catalogSearch]);

  const filteredBuiltins = useMemo(() => {
    const list = kind === "book" ? syntaxQuery.data?.book_builtins ?? [] : syntaxQuery.data?.flow_builtins ?? [];
    const q = catalogSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter((b) => b.toLowerCase().includes(q));
  }, [syntaxQuery.data, kind, catalogSearch]);

  const validateMut = useMutation({
    mutationFn: () =>
      api.post<ValidationCheck>(`/api/scripts/${kind}/validate`, {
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
      api.post<{ name: string; version: number; check?: ValidationCheck }>(`/api/scripts/${kind}`, {
        name: formName.trim(),
        content: formContent,
      }),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ["scripts", kind] });
      void qc.invalidateQueries({ queryKey: ["script-detail", kind, res.name] });
      if (res.check && !res.check.valid) {
        setCheckResult(res.check);
        setFormError(`Saved v${res.version}, but it is invalid and cannot run.`);
        return;
      }
      toast.push(`Saved ${res.name} v${res.version}.`, "ok");
      setEditing(false);
      navigate(`#${meta.view}/${encodeURIComponent(res.name)}`);
    },
    onError: (err) => {
      setFormError(err instanceof Error ? err.message : "Save failed.");
    },
  });

  const reviewMut = useMutation({
    mutationFn: () => {
      if (!item) return Promise.resolve(null);
      return api.post(`/api/flows/${encodeURIComponent(item.name)}/review`, {
        sha256: item.sha256,
        note: reviewNote.trim(),
      });
    },
    onSuccess: () => {
      toast.push(`Reviewed ${item?.name} v${item?.version}.`, "ok");
      setReviewOpen(false);
      setReviewNote("");
      void qc.invalidateQueries({ queryKey: ["script-detail", kind, name] });
      void qc.invalidateQueries({ queryKey: ["scripts", kind] });
    },
    onError: (err) => {
      setReviewError(err instanceof Error ? err.message : "Flow review failed.");
    },
  });

  const startEdit = () => {
    if (!item) return;
    setFormName(item.name);
    setFormContent(item.content || "");
    userEditedRef.current = true;
    setCheckResult(null);
    setFormError(null);
    setEditing(true);
  };

  const insertSnippet = (snippet: string) => {
    userEditedRef.current = true;
    setFormContent((prev) => (prev.endsWith("\n") || prev === "" ? `${prev}${snippet}\n` : `${prev}\n${snippet}\n`));
  };

  const renderCatalogSidebar = () => (
    <Card className="h-fit" data-testid="function-catalog-sidebar">
      <CardHeader className="py-2.5">
        <div className="flex items-center gap-1.5">
          <BookOpen className="h-3.5 w-3.5 text-[var(--accent)]" />
          <CardTitle className="text-xs">Function Catalog</CardTitle>
        </div>
        <Button variant="ghost" size="sm" onClick={() => setCatalogOpen(false)} aria-label="Collapse function catalog">
          <ChevronRight className="h-3.5 w-3.5" />
        </Button>
      </CardHeader>
      <CardBody className="space-y-3 p-3">
        <div className="relative">
          <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            value={catalogSearch}
            onChange={(e) => setCatalogSearch(e.target.value)}
            placeholder="Filter functions & builtins..."
            aria-label="Filter function catalog"
            className="pl-8 text-xs"
          />
        </div>

        <div className="space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
            Approved functions ({filteredCatalogFns.length})
          </div>
          {syntaxQuery.isLoading ? (
            <Skeleton className="h-20 w-full" />
          ) : filteredCatalogFns.length === 0 ? (
            <p className="text-xs text-[var(--text-muted)] m-0">No approved functions match.</p>
          ) : (
            <ul className="max-h-52 overflow-y-auto divide-y divide-[var(--border-default)] rounded-lg border border-[var(--border-default)] m-0 p-0 list-none">
              {filteredCatalogFns.map((fn) => (
                <li key={`${fn.import}:${fn.name}`} className="px-2.5 py-2 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-1.5">
                    <code className="font-mono font-semibold text-[var(--text-primary)] truncate">{fn.name}</code>
                    <SeverityPill severity={fn.severity} />
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
                    <span className="font-mono truncate">{fn.import ? `import ${fn.import};` : "catalog"}</span>
                    {editing && (
                      <button
                        type="button"
                        onClick={() => insertSnippet(`${fn.name}();`)}
                        className="text-[var(--accent)] hover:underline cursor-pointer shrink-0"
                      >
                        Insert
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-muted)]">
            {meta.langName} builtins ({filteredBuiltins.length})
          </div>
          <div className="flex flex-wrap gap-1 max-h-36 overflow-y-auto">
            {filteredBuiltins.map((b) => (
              <button
                key={b}
                type="button"
                disabled={!editing}
                onClick={() => insertSnippet(`${b}()`)}
                className="rounded border border-[var(--border-default)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:cursor-default cursor-pointer"
                title={editing ? `Insert ${b}()` : b}
              >
                {b}
              </button>
            ))}
          </div>
        </div>
      </CardBody>
    </Card>
  );

  if (mode === "detail" && detailQuery.isLoading) {
    return (
      <PageLayout archetype="fluid" className="space-y-4">
        <Skeleton className="h-16 w-full rounded-xl" />
        <Skeleton className="h-96 w-full rounded-xl" />
      </PageLayout>
    );
  }

  if (mode === "detail" && (detailQuery.isError || !item)) {
    return (
      <PageLayout archetype="fluid">
        <EmptyState
          title={`${meta.label} not found`}
          description={detailQuery.error instanceof Error ? detailQuery.error.message : `Could not load ${meta.one}.`}
          action={<Button onClick={() => navigate(`#${meta.view}`)}>Back to {meta.title}</Button>}
        />
      </PageLayout>
    );
  }

  // Editor mode (new or editing existing)
  if (editing) {
    const isNew = mode === "new";
    return (
      <PageLayout archetype="fluid" className="space-y-4" data-testid={`script-editor-${kind}`}>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className={catalogOpen ? "lg:col-span-8" : "lg:col-span-12"}>
            <Card>
              <CardHeader className="flex-wrap">
                <div className="flex items-center gap-2">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      if (isNew) navigate(`#${meta.view}`);
                      else setEditing(false);
                    }}
                  >
                    <ArrowLeft className="h-4 w-4" />
                    Back
                  </Button>
                  <CardTitle>
                    {isNew ? `New ${meta.one}` : `Edit ${formName}`}{" "}
                    <span className="font-mono text-xs font-normal text-[var(--text-muted)]">{meta.ext}</span>
                  </CardTitle>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {!catalogOpen && (
                    <Button variant="ghost" size="sm" onClick={() => setCatalogOpen(true)}>
                      <BookOpen className="h-3.5 w-3.5" />
                      Function catalog
                    </Button>
                  )}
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
                        setFormError("Name is required.");
                        return;
                      }
                      saveMut.mutate();
                    }}
                    disabled={saveMut.isPending}
                  >
                    <Save className="h-3.5 w-3.5" />
                    {saveMut.isPending ? "Saving..." : "Save"}
                  </Button>
                </div>
              </CardHeader>

              <CardBody className="space-y-4">
                <div>
                  <Label htmlFor="script-name">Name</Label>
                  <Input
                    id="script-name"
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    readOnly={!isNew}
                    placeholder="a-z 0-9 _"
                  />
                </div>

                <div>
                  <Label>Source ({meta.langName})</Label>
                  <LazyCodeEditor
                    dirty={
                      formName !== (item?.name ?? "") ||
                      formContent !== (item?.content ?? syntaxQuery.data?.templates[kind] ?? "")
                    }
                    value={formContent}
                    onChange={(v) => {
                      userEditedRef.current = true;
                      setFormContent(v);
                    }}
                    language={kind === "book" ? "actionbook" : "actionflow"}
                    diagnostics={diagnostics}
                    syntaxHints={syntaxHints}
                    minHeight="380px"
                    ariaLabel={`${meta.langName} source editor`}
                  />
                </div>

                {checkResult && <ValidationBanner check={checkResult} />}
                <FieldError message={formError} />
              </CardBody>
            </Card>
          </div>

          {catalogOpen && <div className="lg:col-span-4">{renderCatalogSidebar()}</div>}
        </div>
      </PageLayout>
    );
  }

  // Detail read-only view
  const isLatest = versions.length === 0 || versions[0].version === item!.version;
  const mine = me.username === item!.created_by;
  const canReview =
    kind === "flow" && canFlowReview && item!.valid && !review && isLatest && (!mine || canSelfDecide);
  const canStartRun = canRun && isLatest && item!.valid && (kind === "book" || !!review);

  return (
    <PageLayout archetype="fluid" className="space-y-4" data-testid={`script-detail-${kind}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <Button variant="ghost" size="sm" onClick={() => navigate(`#${meta.view}`)}>
            <ArrowLeft className="h-4 w-4" />
            All {meta.title}
          </Button>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-lg font-semibold text-[var(--text-primary)] m-0 truncate">
                {item!.title || item!.name}
              </h1>
              <span className="font-mono text-xs text-[var(--text-muted)]">
                {item!.name}
                {meta.ext} v{item!.version}
              </span>
              <SeverityPill severity={item!.severity} />
              {detailQuery.data?.durable && <DurableBadge />}
              {kind === "flow" && typeof detailQuery.data?.concurrency === "number" && <ConcurrencyBadge n={detailQuery.data.concurrency} />}
              {!item!.valid && <Badge tone="danger">invalid</Badge>}
              {kind === "flow" && <ReviewStateCell r={detailQuery.data?.review_state ?? (review ? { state: "reviewed", by: review.review_by, ms: review.review_ms } : null)} />}
            </div>
            <p className="text-xs text-[var(--text-muted)] m-0 mt-0.5">
              {meta.label} · by {item!.created_by} {ago(item!.created_ms)}
              {review ? ` · reviewed by ${review.review_by} ${ago(review.review_ms)}` : ""}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!catalogOpen && (
            <Button variant="ghost" size="sm" onClick={() => setCatalogOpen(true)}>
              <BookOpen className="h-3.5 w-3.5" />
              Function catalog
            </Button>
          )}
          {canStartRun && (
            <Button variant="primary" size="sm" onClick={() => setRunOpen(true)}>
              <Play className="h-3.5 w-3.5" />
              Run…
            </Button>
          )}
          {kind === "flow" && detailQuery.data?.review_state?.step && detailQuery.data.review_state.state !== "reviewed" && (
            <a className="text-xs text-[var(--accent)] hover:underline" href={`#approvals/review/${encodeURIComponent(detailQuery.data.review_state.step)}`}>
              Open the review in Approvals
            </a>
          )}
          {canReview && (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setReviewError(null);
                setReviewNote("");
                setReviewOpen(true);
              }}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              Review &amp; allow runs
            </Button>
          )}
          {canWrite && (
            <Button variant="secondary" size="sm" onClick={startEdit}>
              <Edit3 className="h-3.5 w-3.5" />
              Edit
            </Button>
          )}
          {canDelete && (
            <Button variant="danger" size="sm" onClick={() => setDeleteOpen(true)}>
              <Trash2 className="h-3.5 w-3.5" />
              Delete…
            </Button>
          )}
        </div>
      </div>

      {item!.description && (
        <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs text-[var(--text-secondary)]">
          {item!.description}
        </div>
      )}

      {!item!.valid && item!.last_error && (
        <div className="rounded-lg border border-[var(--danger)]/40 bg-[var(--danger-soft)] px-4 py-2.5 font-mono text-xs text-[var(--danger)]">
          {item!.last_error}
        </div>
      )}

      {(detailQuery.data?.used_by_responses?.length ?? 0) > 0 && (
        <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs" data-testid="used-by-responses">
          Used by incident response rules:{" "}
          {detailQuery.data!.used_by_responses!.map((r, idx) => (
            <span key={r}>
              {idx > 0 && ", "}
              <a className="font-mono text-[var(--accent)] hover:underline" href="#settings/incidentrules">{r}</a>
            </span>
          ))}
        </div>
      )}

      {kind === "flow" && (detailQuery.data?.review_history?.length ?? 0) > 0 && (
        <details className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs" data-testid="review-history">
          <summary className="cursor-pointer font-medium">Review history ({detailQuery.data!.review_history!.length})</summary>
          <ul className="m-0 mt-2 space-y-1 pl-4">
            {detailQuery.data!.review_history!.map((h) => (
              <li key={h.id}>
                <a className="font-mono hover:underline" href={`#approvals/review/${encodeURIComponent(h.id)}`}>v{h.version}</a> · {h.status}
                {h.status === "pending" ? ` · waiting for ${h.assignees.join(", ")} since ${ago(h.created_ms)}` : ""}
                {h.decided_by ? ` · by ${h.decided_by} ${ago(h.decided_ms)}` : ""}
                {h.note ? ` · ${h.note}` : ""}
                {h.assign_reason.startsWith("passed on:") ? ` · ${h.assign_reason}` : ""}
              </li>
            ))}
          </ul>
        </details>
      )}

      {kind === "flow" && !review && mine && !canSelfDecide && (
        <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--warn-soft)] px-4 py-2.5 text-xs text-[var(--text-primary)]">
          Another person with <code className="font-mono">flow.review</code> must review this workflow before it can
          run.
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>
                Source ({meta.langName} · v{item!.version})
              </CardTitle>
              <span className="font-mono text-[11px] text-[var(--text-muted)]" title={item!.sha256}>
                sha256:{item!.sha256.slice(0, 12)}
              </span>
            </CardHeader>
            <CardBody>
              <LazyCodeEditor
                value={item!.content || ""}
                language={kind === "book" ? "actionbook" : "actionflow"}
                readOnly
                syntaxHints={syntaxHints}
                minHeight="380px"
                ariaLabel={`${meta.langName} source viewer`}
              />
            </CardBody>
          </Card>
        </div>

        <div className="lg:col-span-4 space-y-4">
          {catalogOpen && renderCatalogSidebar()}

          <Card>
            <CardHeader>
              <CardTitle>Versions ({versions.length})</CardTitle>
            </CardHeader>
            <CardBody className="p-0">
              <ul className="divide-y divide-[var(--border-default)] m-0 p-0 list-none">
                {versions.map((v) => {
                  const active = v.version === item!.version;
                  return (
                    <li
                      key={v.version}
                      className={`flex items-center justify-between gap-2 px-4 py-2 text-xs ${
                        active ? "bg-[var(--accent-soft)]/50" : ""
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => navigate(`#${meta.view}/${encodeURIComponent(item!.name)}/${v.version}`)}
                        className="font-mono font-semibold text-[var(--accent)] hover:underline cursor-pointer"
                      >
                        v{v.version}
                      </button>
                      {!v.valid && <Badge tone="danger">invalid</Badge>}
                      <span className="text-[11px] text-[var(--text-muted)] truncate">
                        {v.created_by} · {ago(v.created_ms)}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </CardBody>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Recent runs ({runs.length})</CardTitle>
            </CardHeader>
            <CardBody className="p-0">
              {runs.length === 0 ? (
                <p className="p-4 text-xs text-[var(--text-muted)] m-0">Not run yet.</p>
              ) : (
                <ul className="divide-y divide-[var(--border-default)] m-0 p-0 list-none">
                  {runs.map((r, idx) => {
                    const href =
                      kind === "book" && r.br_exid
                        ? `#runs/exec/${encodeURIComponent(r.br_exid)}`
                        : r.fw_exid
                          ? `#runs/flow/${encodeURIComponent(r.fw_exid)}`
                          : "#runs";
                    return (
                      <li key={r.br_exid || r.fw_exid || idx} className="flex items-center justify-between gap-2 px-4 py-2 text-xs">
                        <div className="min-w-0">
                          <a
                            href={href}
                            onClick={(e) => {
                              e.preventDefault();
                              navigate(href);
                            }}
                            className="font-medium text-[var(--accent)] hover:underline block truncate"
                          >
                            {kind === "book" ? r.hostname || r.br_exid : r.fw_exid || "run"}
                          </a>
                          <div className="text-[11px] text-[var(--text-muted)] truncate">
                            v{r.version} · {r.requester} · {ago(r.created_ms)}
                          </div>
                        </div>
                        <StatePill state={r.status} />
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardBody>
          </Card>
        </div>
      </div>

      {/* Flow Review Dialog */}
      <Dialog
        open={reviewOpen}
        onOpenChange={setReviewOpen}
        title={`Review ${item!.name} v${item!.version}`}
        description="The review is bound to this exact sha256 content. Any edit requires a fresh review."
        footer={
          <>
            <Button variant="secondary" onClick={() => setReviewOpen(false)} disabled={reviewMut.isPending}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => reviewMut.mutate()} disabled={reviewMut.isPending}>
              {reviewMut.isPending ? "Reviewing..." : "Allow runs"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div>
            <Label htmlFor="flow-review-note">Review note (optional)</Label>
            <Input
              id="flow-review-note"
              value={reviewNote}
              onChange={(e) => setReviewNote(e.target.value)}
              placeholder="Verified steps and target guards"
            />
          </div>
          <FieldError message={reviewError} />
        </div>
      </Dialog>

      <RunScriptDialog
        open={runOpen}
        onOpenChange={setRunOpen}
        kind={kind}
        name={item!.name}
        source={item!.content || ""}
      />

      <DeleteScriptDialog
        kind={kind}
        name={deleteOpen ? item!.name : null}
        onClose={() => setDeleteOpen(false)}
        onDeleted={() => {
          void qc.invalidateQueries({ queryKey: ["scripts", kind] });
          navigate(`#${meta.view}`);
        }}
      />
    </PageLayout>
  );
}
