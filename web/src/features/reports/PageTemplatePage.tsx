// SPDX-License-Identifier: AGPL-3.0-only

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, Copy, Edit3, Play, Save, ShieldCheck, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { ApiError } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { LazyCodeEditor, type EditorDiagnostic } from "../../components/editor/LazyCodeEditor";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle, EmptyState, Skeleton } from "../../components/ui/Card";
import { ConfirmDialog } from "../../components/ui/Dialog";
import { FieldError, Input, Label } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { ago } from "../../lib/format";
import { navigate } from "../../router/hashRouter";
import { pageErrorsFrom, pageKeys, pagesApi, splitRunError, type PageError, type PageParam } from "./api";
import { AssistColumn } from "../../components/assist/AssistPanel";
import { PageAssistPanel } from "./PageAssistPanel";
import { RunPageDialog } from "./RunPageDialog";

const NAME = /^[a-z0-9_][a-z0-9_/-]*$/;

const STARTER = `{%@
 @title = My report
 @param = days: number = 1, min 1, max 31, "Days"
%}
# My report

{% let runs = query("book/runs", { range: str(params.days) + "d" }); %}
{%= value(len(runs), { label: "Runs", fmt: "num0" }) %}

{%= table(runs, { limit: 20 }) %}
`;

function ErrorList({ errors, warn = false }: { errors: PageError[]; warn?: boolean }) {
  return (
    <div data-testid="page-errors" className="space-y-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 text-xs">
      {errors.map((e, k) => (
        <div key={k} className={`font-mono ${warn ? "text-[var(--warn-ink)]" : "text-[var(--danger)]"}`}>
          {e.line > 0 && (
            <span className="font-semibold">
              L{e.line}
              {e.col > 0 ? `:${e.col}` : ""}{" "}
            </span>
          )}
          {e.message}
        </div>
      ))}
    </div>
  );
}

function ParamList({ params }: { params: PageParam[] }) {
  if (!params.length) return <span className="text-xs text-[var(--ink-3)]">No parameters.</span>;
  return (
    <div className="flex flex-wrap gap-1.5">
      {params.map((p) => (
        <span key={p.name} className="rounded border border-[var(--line-default)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-xs" title={p.label || undefined}>
          <span className="font-mono font-semibold">{p.name}</span>
          <span className="text-[var(--ink-3)]">
            : {p.type === "enum" && p.options?.length ? `enum(${p.options.join("|")})` : p.type}
            {p.default !== undefined && p.default !== null ? ` = ${String(p.default)}` : ""}
            {p.required ? " · required" : ""}
          </span>
        </span>
      ))}
    </div>
  );
}

export function PageTemplatePage({ me, name }: { me: MeResponse; name: string }) {
  const isNew = name === "new";
  const qc = useQueryClient();
  const toast = useToast();
  const canWrite = me.permissions.includes("page.write");
  const canRun = me.permissions.includes("page.run");
  const canDelete = me.permissions.includes("page.delete");

  const detail = useQuery({
    queryKey: pageKeys.page(name),
    queryFn: () => pagesApi.get(name),
    enabled: !isNew,
  });
  const item = detail.data;

  const [editing, setEditing] = useState(isNew);
  const [formName, setFormName] = useState(isNew ? "" : name);
  const [content, setContent] = useState(isNew ? STARTER : "");
  const [errors, setErrors] = useState<PageError[] | null>(null);
  const [warnings, setWarnings] = useState<PageError[]>([]);
  const [validParams, setValidParams] = useState<PageParam[] | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [runOpen, setRunOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);

  const copying = editing && !isNew && !!item?.official;
  const nameEditable = isNew || copying;

  const diagnostics: EditorDiagnostic[] = useMemo(
    () => [
      ...(errors ?? []).filter((e) => e.line > 0).map((e) => ({ line: e.line, col: e.col, severity: "error" as const, message: e.message })),
      ...warnings.filter((e) => e.line > 0).map((e) => ({ line: e.line, col: e.col, severity: "warning" as const, message: e.message })),
    ],
    [errors, warnings],
  );

  const validate = useMutation({
    mutationFn: () => pagesApi.validate(content),
    onSuccess: (res) => {
      setErrors(res.errors ?? []);
      setWarnings(res.warnings ?? []);
      setValidParams(res.ok ? (res.params ?? []) : null);
      setFormError(null);
    },
    onError: (err) => setFormError(err instanceof Error ? err.message : "Validation failed."),
  });

  const save = useMutation({
    mutationFn: () => pagesApi.save(formName.trim(), content),
    onSuccess: (res) => {
      const saved = res?.name || formName.trim();
      void qc.invalidateQueries({ queryKey: pageKeys.pages });
      const warned = res?.warnings?.length ?? 0;
      toast.push(`Saved ${saved}${res?.version ? ` v${res.version}` : ""}${warned ? ` with ${warned} warning${warned === 1 ? "" : "s"}` : ""}.`, warned ? "info" : "ok");
      setErrors(null);
      setEditing(false);
      if (saved !== name) navigate(`#pages/${encodeURIComponent(saved)}`);
    },
    onError: (err) => {
      const list = err instanceof ApiError ? pageErrorsFrom(err.body) : [];
      if (list.length) {
        setErrors(list);
        setFormError("The template is invalid and was not saved.");
      } else {
        setFormError(err instanceof Error ? err.message : "Save failed.");
      }
    },
  });

  const remove = useMutation({
    mutationFn: () => pagesApi.remove(name),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: pageKeys.pages });
      toast.push(`Deleted ${name}.`, "ok");
      navigate("#pages");
    },
    onError: (err) => {
      setDeleteOpen(false);
      toast.push(err instanceof Error ? err.message : "Delete failed.", "error");
    },
  });

  const startEdit = (copy: boolean) => {
    if (!item) return;
    setContent(item.content ?? "");
    setFormName(copy ? `${item.name.replace(/\//g, "_")}_copy` : item.name);
    setErrors(null);
    setValidParams(null);
    setFormError(null);
    setEditing(true);
  };

  if (!isNew && detail.isLoading) {
    return (
      <div className="space-y-4 max-w-6xl">
        <Skeleton className="h-16 w-full rounded-xl" />
        <Skeleton className="h-96 w-full rounded-xl" />
      </div>
    );
  }
  if (!isNew && !item) {
    return (
      <EmptyState
        title="Template not found"
        description={detail.error instanceof Error ? detail.error.message : undefined}
        action={<Button onClick={() => navigate("#pages")}>Back to Reports</Button>}
      />
    );
  }

  if (editing) {
    return (
      <div className="grid items-stretch gap-4 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Card className="min-w-0">
          <CardHeader className="flex-wrap">
            <div className="flex items-center gap-2">
              <Button variant="ghost" size="sm" onClick={() => (isNew ? navigate("#pages") : setEditing(false))}>
                <ArrowLeft className="h-4 w-4" />
                Back
              </Button>
              <CardTitle>
                {isNew ? "New report template" : copying ? `Copy of ${name}` : `Edit ${name}`}{" "}
                <span className="font-mono text-xs font-normal text-[var(--ink-3)]">.page</span>
              </CardTitle>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="secondary" size="sm" onClick={() => validate.mutate()} disabled={validate.isPending}>
                <ShieldCheck className="h-3.5 w-3.5" />
                {validate.isPending ? "Validating..." : "Validate"}
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={save.isPending}
                onClick={() => {
                  setFormError(null);
                  const n = formName.trim();
                  if (!NAME.test(n)) return setFormError("Name must use a-z, 0-9, _ , - or /.");
                  // "run" and "new" are route words under #pages.
                  if (n === "run" || n === "new") return setFormError(`"${n}" is reserved. Pick another name.`);
                  if (copying && n === name) return setFormError("Official templates are read-only. Pick a new name.");
                  save.mutate();
                }}
              >
                <Save className="h-3.5 w-3.5" />
                {save.isPending ? "Saving..." : "Save"}
              </Button>
            </div>
          </CardHeader>
          <CardBody className="space-y-4">
            {copying && (
              <div className="rounded-lg border border-[var(--info-border)] bg-[var(--info-soft)] px-3 py-2 text-xs">
                This is an official template. Your changes are saved as a new template under the name below.
              </div>
            )}
            <div>
              <Label htmlFor="page-name">Name</Label>
              <Input
                id="page-name"
                value={formName}
                readOnly={!nameEditable}
                onChange={(e) => setFormName(e.target.value)}
                placeholder="a-z 0-9 _"
              />
            </div>
            <div>
              <Label>Template (ActionPage)</Label>
              <LazyCodeEditor
                value={content}
                onChange={setContent}
                language="page"
                diagnostics={diagnostics}
                minHeight="max(420px, calc(100vh - 380px))"
                ariaLabel="ActionPage template editor"
              />
            </div>
            {errors && errors.length > 0 && <ErrorList errors={errors} />}
            {warnings.length > 0 && <ErrorList errors={warnings} warn />}
            {errors && errors.length === 0 && (
              <div className="space-y-2 rounded-lg border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3 py-2 text-xs">
                <div className="flex items-center gap-2 font-medium text-[var(--ok)]">
                  <CheckCircle2 className="h-4 w-4" />
                  Valid
                </div>
                {validParams && <ParamList params={validParams} />}
              </div>
            )}
            <FieldError message={formError} />
          </CardBody>
        </Card>
        <AssistColumn>
          <PageAssistPanel
            source={content}
            lastError={(errors ?? []).map((e) => `line ${e.line}:${e.col}: ${e.message}`).join("\n")}
            onApply={setContent}
          />
        </AssistColumn>
      </div>
    );
  }

  const page = item!;
  return (
    <div className="space-y-4 max-w-6xl">
      <Card>
        <CardHeader className="flex-wrap">
          <div className="flex items-center gap-2 min-w-0">
            <Button variant="ghost" size="sm" onClick={() => navigate("#pages")}>
              <ArrowLeft className="h-4 w-4" />
              Reports
            </Button>
            <CardTitle>{page.title || page.name}</CardTitle>
            <span className="font-mono text-xs text-[var(--ink-3)]">
              {page.name} v{page.version}
            </span>
            {page.official && <Badge tone="accent">official</Badge>}
            {page.valid ? <Badge tone="ok">valid</Badge> : <Badge tone="danger">invalid</Badge>}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canRun && (
              <Button variant="primary" size="sm" disabled={!page.valid} onClick={() => setRunOpen(true)}>
                <Play className="h-3.5 w-3.5" />
                Run
              </Button>
            )}
            {canWrite &&
              (page.official ? (
                <Button variant="secondary" size="sm" onClick={() => startEdit(true)}>
                  <Copy className="h-3.5 w-3.5" />
                  Save as copy
                </Button>
              ) : (
                <Button variant="secondary" size="sm" onClick={() => startEdit(false)}>
                  <Edit3 className="h-3.5 w-3.5" />
                  Edit
                </Button>
              ))}
            {canDelete && !page.official && (
              <Button variant="danger" size="sm" onClick={() => setDeleteOpen(true)}>
                <Trash2 className="h-3.5 w-3.5" />
                Delete
              </Button>
            )}
          </div>
        </CardHeader>
        <CardBody className="space-y-3">
          {page.description && <p className="m-0 text-xs text-[var(--ink-2)] whitespace-pre-wrap">{page.description}</p>}
          {page.official && (
            <p className="m-0 text-xs text-[var(--ink-3)]">Official templates are read-only. Use Save as copy to change one.</p>
          )}
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-[var(--ink-3)]">
            Updated {ago(page.updated_ms)}
            {page.updated_by ? ` by ${page.updated_by}` : ""}
            {(page.tags ?? []).map((t) => (
              <Badge key={t}>{t}</Badge>
            ))}
          </div>
          <ParamList params={page.params ?? []} />
          {!page.valid && page.last_error && <ErrorList errors={[{ ...splitError(page.last_error) }]} />}
          <LazyCodeEditor value={page.content ?? ""} language="page" readOnly minHeight="360px" ariaLabel="ActionPage template source" />
        </CardBody>
      </Card>
      {runOpen && <RunPageDialog page={page} open onOpenChange={setRunOpen} />}
      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title={`Delete ${page.name}?`}
        description="Existing reports made from this template stay. Schedules that use it stop working."
        confirmLabel="Delete"
        busy={remove.isPending}
        onConfirm={() => remove.mutate()}
      />
    </div>
  );
}

function splitError(text: string): PageError {
  const e = splitRunError(text);
  return { line: e.line ?? 0, col: e.col ?? 0, message: e.message };
}
